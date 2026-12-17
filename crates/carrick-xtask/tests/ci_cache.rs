#![allow(clippy::unwrap_used, clippy::expect_used)]

const CACHE_WARM_PATCH_PATH: &str = "docs/ci/patches/3705-cache-warm.patch";
const SOFT_A64_HEADROOM_PATCH_PATH: &str = "docs/ci/patches/4173-soft-aarch64-headroom.patch";
const PENDING_CI_WORKFLOW_PATCHES: &[&str] = &[CACHE_WARM_PATCH_PATH, SOFT_A64_HEADROOM_PATCH_PATH];

fn patch_already_applied(root: &std::path::Path, patch: &std::path::Path) -> bool {
    std::process::Command::new("git")
        .current_dir(root)
        .args(["apply", "--reverse", "--check", patch.to_str().unwrap()])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Loads `.github/workflows/ci.yml`, applying any pending director workflow
/// patch in an isolated temporary git tree while it is still unapplied (same
/// handoff pattern as #1648 / #3705). Once the director applies (and removes)
/// the patch file, this reads live `ci.yml`.
fn load_ci_workflow_for_cache_warm() -> yaml_rust2::Yaml {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let pending: Vec<std::path::PathBuf> = PENDING_CI_WORKFLOW_PATCHES
        .iter()
        .map(|rel| root.join(rel))
        .filter(|patch| patch.exists() && !patch_already_applied(&root, patch))
        .collect();
    let text = if !pending.is_empty() {
        let temp = tempfile::tempdir().unwrap();
        let init = std::process::Command::new("git")
            .current_dir(temp.path())
            .args(["init", "-q"])
            .output()
            .unwrap();
        assert!(init.status.success(), "git init failed in tempdir");
        let workflows_dir = temp.path().join(".github/workflows");
        std::fs::create_dir_all(&workflows_dir).unwrap();
        std::fs::copy(
            root.join(".github/workflows/ci.yml"),
            workflows_dir.join("ci.yml"),
        )
        .unwrap();
        for patch in &pending {
            let applied = std::process::Command::new("git")
                .current_dir(temp.path())
                .args(["apply", patch.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(
                applied.status.success(),
                "git apply {} failed: {}",
                patch.display(),
                String::from_utf8_lossy(&applied.stderr)
            );
        }
        std::fs::read_to_string(workflows_dir.join("ci.yml")).unwrap()
    } else {
        std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap()
    };
    yaml_rust2::YamlLoader::load_from_str(&text)
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
}

#[test]
fn only_trusted_warmer_publishes_bounded_shared_compiler_caches() {
    let workflow = load_ci_workflow_for_cache_warm();
    assert_eq!(workflow["env"]["SCCACHE_CACHE_SIZE"].as_str(), Some("3G"));
    let jobs = workflow["jobs"].as_hash().unwrap();
    for (job, body) in jobs {
        let Some(steps) = body["steps"].as_vec() else {
            continue;
        };
        for step in steps {
            let Some(action) = step["uses"].as_str() else {
                continue;
            };
            assert!(
                !action.starts_with("actions/cache@"),
                "cache readers must use restore-only actions"
            );
            if action.starts_with("actions/cache/save@") && job.as_str() != Some("cache-warm") {
                let condition = step["if"].as_str().unwrap();
                assert!(condition.contains("refs/heads/main"));
                assert!(condition.contains("'schedule'"));
                assert!(condition.contains("'workflow_dispatch'"));
            }
            if action.starts_with("Swatinem/rust-cache@") {
                if matches!(job.as_str(), Some("lint-clippy" | "macos-clippy")) {
                    let condition = step["with"]["save-if"].as_str().unwrap();
                    assert!(condition.contains("refs/heads/main"));
                    assert!(condition.contains("'schedule'"));
                    assert!(condition.contains("'workflow_dispatch'"));
                } else {
                    assert_eq!(step["with"]["save-if"].as_bool(), Some(false), "{job:?}");
                }
                assert!(
                    step["with"]["shared-key"]
                        .as_str()
                        .unwrap()
                        .ends_with("-v2")
                );
                assert!(step["with"]["cache-directories"].is_badvalue());
                assert_eq!(
                    step["with"]["cache-targets"].as_bool(),
                    Some(matches!(job.as_str(), Some("lint-clippy" | "macos-clippy")))
                );
            }
            if step["with"]["key"]
                .as_str()
                .is_some_and(|k| k.starts_with("sccache-"))
            {
                assert!(
                    step["with"]["key"]
                        .as_str()
                        .unwrap()
                        .contains("hashFiles('Cargo.lock', 'rust-toolchain.toml')")
                );
                let key = step["with"]["key"].as_str().unwrap();
                assert!(key.ends_with("-${{ github.run_id }}"));
                if action.starts_with("actions/cache/save@") {
                    assert_eq!(job.as_str(), Some("cache-warm"));
                } else {
                    assert!(action.starts_with("actions/cache/restore@"));
                    let prefixes: Vec<_> = step["with"]["restore-keys"]
                        .as_str()
                        .unwrap()
                        .lines()
                        .collect();
                    assert_eq!(prefixes.len(), 2);
                    assert_eq!(
                        prefixes[0],
                        key.strip_suffix("${{ github.run_id }}").unwrap()
                    );
                    assert_eq!(
                        prefixes[1],
                        format!("{}-", key.split("-${{ hashFiles").next().unwrap())
                    );
                }
            }
        }
    }
    let warmer = &workflow["jobs"]["cache-warm"];
    let condition = warmer["if"].as_str().unwrap();
    assert!(condition.contains("'schedule'"));
    assert!(condition.contains("'workflow_dispatch'"));
    assert!(condition.contains("refs/heads/main"));
    let entries = warmer["strategy"]["matrix"]["include"].as_vec().unwrap();
    assert_eq!(
        entries.len(),
        8,
        "cache-warm splits linux-x64 (3) + darwin-hosted (3) + linux-arm64 (2)"
    );
    let families: std::collections::BTreeSet<&str> = entries
        .iter()
        .map(|entry| entry["family"].as_str().unwrap())
        .collect();
    assert_eq!(
        families,
        std::collections::BTreeSet::from(["darwin-hosted", "linux-arm64", "linux-x64"])
    );
    assert!(
        entries
            .iter()
            .all(|f| !f["runner"].as_str().unwrap().contains("self-hosted"))
    );
}

#[test]
fn cross_toolchain_installs_restore_their_package_cache_first() {
    let workflow = &load_ci_workflow_for_cache_warm();
    let mut installs = 0;
    for (job, body) in workflow["jobs"].as_hash().unwrap() {
        let Some(steps) = body["steps"].as_vec() else {
            continue;
        };
        for (index, step) in steps.iter().enumerate() {
            let Some(recipe) = step["run"]
                .as_str()
                .and_then(|run| run.strip_prefix("just "))
                .filter(|recipe| recipe.starts_with("ci-install-") && recipe.ends_with("-cross"))
            else {
                continue;
            };
            installs += 1;
            let restore = &steps[index - 1];
            assert!(
                restore["uses"]
                    .as_str()
                    .is_some_and(|uses| uses.starts_with("actions/cache/restore@")),
                "{job:?}: {recipe} must follow its package cache"
            );
            assert_eq!(
                restore["with"]["path"].as_str(),
                Some("${{ runner.temp }}/apt-cross")
            );
            let key = restore["with"]["key"].as_str().unwrap();
            assert!(key.starts_with(&format!("apt-{recipe}-")), "{key}");
            assert!(
                key.contains("${{ steps.runner-image.outputs.id }}"),
                "{key}"
            );
            assert!(key.contains("hashFiles('scripts/ci/apt-cached-install.sh')"));
            assert_eq!(steps[index - 2]["id"].as_str(), Some("runner-image"));
            // A throttled mirror's partial progress resumes on the next run.
            let partial = format!("{key}-partial-");
            assert_eq!(
                restore["with"]["restore-keys"].as_str(),
                Some(partial.as_str())
            );
            let choose = &steps[index + 1];
            assert_eq!(choose["id"].as_str(), Some("apt-cross-key"));
            let choose = choose["run"].as_str().unwrap();
            assert!(choose.contains(&format!("echo \"key={key}\"")), "{choose}");
            assert!(
                choose.contains(&format!("key={partial}${{{{ github.run_id }}}}")),
                "{choose}"
            );
            let save = &steps[index + 2];
            assert!(
                save["uses"]
                    .as_str()
                    .is_some_and(|uses| uses.starts_with("actions/cache/save@"))
            );
            // Trusted main runs retain partial installs; PR/queue readers never publish.
            let condition = save["if"].as_str().unwrap();
            assert!(condition.contains("!cancelled()"));
            assert!(condition.contains("refs/heads/main"));
            assert!(condition.contains("'schedule'"));
            assert!(condition.contains("'workflow_dispatch'"));
            assert_eq!(
                save["with"]["key"].as_str(),
                Some("${{ steps.apt-cross-key.outputs.key }}")
            );
        }
    }
    assert_eq!(installs, 5, "every cross toolchain install is cached");
}

#[test]
// The script runs on hosted Ubuntu; GNU timeout is absent from stock macOS.
#[cfg(target_os = "linux")]
fn warm_apt_cache_installs_without_contacting_the_mirror() {
    // #615: a crawling mirror failed `portable` seven times in one day.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("scripts/ci/apt-cached-install.sh");
    let temp = tempfile::tempdir().unwrap();
    let bin = temp.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let log = temp.path().join("apt.log");
    for (name, body) in [
        ("sudo", "#!/bin/sh\nexec \"$@\"\n".to_owned()),
        (
            "dpkg",
            format!("#!/bin/sh\necho \"dpkg $*\" >> '{}'\n", log.display()),
        ),
        (
            "apt-get",
            format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\ncase \"$*\" in *--download-only*)\n  [ -n \"$APT_STUB_FAIL_DOWNLOAD\" ] && exit 100\n  for a in \"$@\"; do case \"$a\" in Dir::Cache::archives=*) touch \"${{a#Dir::Cache::archives=}}/pkg_1.0_amd64.deb\";; esac; done;;\nesac\n",
                log.display()
            ),
        ),
    ] {
        let path = bin.join(name);
        carrick_test_support::executable::write_executable(&path, body);
    }
    let cache = temp.path().join("apt-cross");
    let run = |packages: &[&str]| {
        let _ = std::fs::remove_file(&log);
        let status = std::process::Command::new(&script)
            .arg(&cache)
            .args(packages)
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::read_to_string(&log).unwrap()
    };
    let cold = run(&["gcc-aarch64-linux-gnu"]);
    assert!(cold.contains("update"), "{cold}");
    assert!(cold.contains("--download-only"), "{cold}");
    let warm = run(&["gcc-aarch64-linux-gnu"]);
    assert!(
        !warm.contains("update"),
        "warm cache contacted the mirror: {warm}"
    );
    assert!(!warm.contains("--download-only"), "{warm}");
    assert!(warm.contains("dpkg -i "), "{warm}");
    assert!(warm.contains("pkg_1.0_amd64.deb"), "{warm}");
    let changed = run(&["clang", "llvm"]);
    assert!(
        changed.contains("update"),
        "a different package set must refetch: {changed}"
    );

    // A download that dies part-way keeps what it fetched and is not marked
    // complete; the next run resumes instead of starting over.
    let partial = temp.path().join("partial-cache");
    std::fs::create_dir(&partial).unwrap();
    std::fs::write(partial.join("kept_1.0_amd64.deb"), "").unwrap();
    let failed = std::process::Command::new(&script)
        .arg(&partial)
        .arg("gcc-aarch64-linux-gnu")
        .env(
            "PATH",
            format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
        )
        .env("APT_STUB_FAIL_DOWNLOAD", "1")
        .status()
        .unwrap();
    assert!(!failed.success());
    assert!(partial.join("kept_1.0_amd64.deb").exists());
    assert!(!partial.join("complete").exists());
}

#[test]
fn linux_test_consumers_share_one_artifact_and_clippy_union() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let docs = yaml_rust2::YamlLoader::load_from_str(&text).unwrap();
    assert_eq!(docs[0]["env"]["CARGO_INCREMENTAL"].as_str(), Some("0"));
    let jobs = &docs[0]["jobs"];
    assert!(
        jobs["xtask-tests-build"]["steps"]
            .as_vec()
            .unwrap()
            .iter()
            .any(|s| s["run"].as_str() == Some("just ci-build-xtask-tests"))
    );
    for job in ["lint-gates", "lint-domains", "portable"] {
        assert!(
            jobs[job]["needs"]
                .as_vec()
                .unwrap()
                .iter()
                .any(|n| n.as_str() == Some("xtask-tests-build"))
        );
        assert!(
            jobs[job]["steps"]
                .as_vec()
                .unwrap()
                .iter()
                .any(|s| s["with"]["name"].as_str() == Some("xtask-tests-linux-x64"))
        );
    }
    let changes = &jobs["changes"];
    assert!(
        changes["needs"].is_badvalue(),
        "early checks must not wait on xtask-build"
    );
    assert!(!changes["steps"].as_vec().unwrap().iter().any(|s| {
        s["uses"]
            .as_str()
            .is_some_and(|action| action.starts_with("actions/download-artifact@"))
    }));
    assert!(
        !changes["steps"]
            .as_vec()
            .unwrap()
            .iter()
            .any(|s| s["run"].as_str() == Some("just ci-prebuild-xtask"))
    );
    let steps = jobs["lint-clippy"]["steps"].as_vec().unwrap();
    assert!(
        steps
            .iter()
            .any(|s| s["run"].as_str() == Some("just clippy"))
    );
    assert!(
        !steps
            .iter()
            .any(|s| s["run"].as_str() == Some("just clippy-linux"))
    );
}

#[test]
fn warm_tail_replays_consumer_xtask_builds_after_eviction_pressure() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let workflow = load_ci_workflow_for_cache_warm();
    let warmer = &workflow["jobs"]["cache-warm"];
    let entries = warmer["strategy"]["matrix"]["include"].as_vec().unwrap();
    for (family, cap) in [
        ("linux-x64", "3G"),
        ("darwin-hosted", "2G"),
        ("linux-arm64", "512M"),
    ] {
        let matching: Vec<_> = entries
            .iter()
            .filter(|f| f["family"].as_str() == Some(family))
            .collect();
        assert!(!matching.is_empty(), "missing family {family}");
        for entry in &matching {
            assert_eq!(entry["cache-size"].as_str(), Some(cap), "{entry:?}");
        }
        let gha_savers = matching
            .iter()
            .filter(|f| f["gha-save"].as_bool() == Some(true))
            .count();
        assert_eq!(
            gha_savers, 1,
            "{family}: exactly one critical shard publishes the bounded GHA fallback cache"
        );
    }

    let warm_step = warmer["steps"]
        .as_vec()
        .unwrap()
        .iter()
        .find(|s| {
            s["run"]
                .as_str()
                .is_some_and(|run| run.contains("scripts/ci/cache-warm.sh"))
        })
        .expect("cache-warm must invoke scripts/ci/cache-warm.sh");
    assert_eq!(
        warm_step["env"]["RUSTC_WRAPPER"].as_str(),
        Some("sccache"),
        "warm step must keep RUSTC_WRAPPER=sccache"
    );
    assert_eq!(
        warm_step["env"]["FAMILY"].as_str(),
        Some("${{ matrix.family }}"),
        "warm step must pass FAMILY via env"
    );
    assert_eq!(
        warm_step["env"]["SHARD"].as_str(),
        Some("${{ matrix.shard }}"),
        "warm step must pass SHARD via env"
    );
    let warm_run = warm_step["run"].as_str().unwrap().trim();
    assert_eq!(warm_run, "scripts/ci/cache-warm.sh \"$FAMILY\" \"$SHARD\"");

    let script = std::fs::read_to_string(root.join("scripts/ci/cache-warm.sh")).unwrap();
    assert!(
        !script.contains("CARGO_TARGET_DIR="),
        "cache keys must match consumers"
    );

    // Every critical tail shard starts with a fresh ephemeral target directory
    // (no preceding cross/doc/fuzz builds), prebuilds lean xtask, exports
    // CARRICK_XTASK_BIN, and warms its exact consumer test graphs.
    let justfile = std::fs::read_to_string(root.join("justfile")).unwrap();
    assert!(justfile.contains("test-batch --export target/xtask-tests.tar.gz _test-xtask-ci"));
    for recipe in [
        "_test-xtask *ARGS:",
        "_test-xtask-shards:",
        "_test-xtask-domain-unit:",
        "_test-xtask-domain-integration:",
    ] {
        let body = justfile
            .split(recipe)
            .nth(1)
            .unwrap()
            .split("\n\n")
            .next()
            .unwrap();
        assert!(
            body.contains("--all-features"),
            "{recipe}: consumer feature set drift"
        );
    }
}

#[test]
fn hosted_jobs_read_the_r2_compiler_cache_and_only_the_warmer_writes() {
    // #858: the bounded GitHub cache thrashed (the linux-x64 warmer hit 29% of
    // its own unchanged replay at 3 GiB). Hosted jobs read R2 with a read-only
    // token; only cache-warm writes; forks fall back to the GitHub cache.
    let workflow = load_ci_workflow_for_cache_warm();
    let env = &workflow["env"];
    assert_eq!(
        env["CARRICK_SCCACHE_R2_BUCKET"].as_str(),
        Some("carrick-sccache")
    );
    assert!(env["SCCACHE_BUCKET"].is_badvalue(), "selected per job");
    let mut readers = std::collections::BTreeSet::new();
    for (job, body) in workflow["jobs"].as_hash().unwrap() {
        let job = job.as_str().unwrap();
        let Some(steps) = body["steps"].as_vec() else {
            continue;
        };
        for (index, step) in steps.iter().enumerate() {
            let Some(key) = step["with"]["key"]
                .as_str()
                .filter(|k| k.starts_with("sccache-"))
            else {
                continue;
            };
            let family = key
                .strip_prefix("sccache-")
                .unwrap()
                .split("-${{ hashFiles")
                .next()
                .unwrap();
            let is_save = step["uses"]
                .as_str()
                .is_some_and(|uses| uses.starts_with("actions/cache/save@"));
            if is_save {
                assert_eq!(job, "cache-warm");
                assert_eq!(
                    step["if"].as_str(),
                    Some(
                        "steps.compiler-cache.outputs.backend == 'gha' && matrix.gha-save == true"
                    ),
                    "{job}: only the designated shard per family saves the bounded GHA fallback cache"
                );
                continue;
            }
            assert_eq!(
                step["if"].as_str(),
                Some("steps.compiler-cache.outputs.backend == 'gha'"),
                "{job}: GitHub cache restore runs only on the fallback backend"
            );
            readers.insert(job.to_owned());
            let configure = &steps[index - 1];
            assert_eq!(configure["id"].as_str(), Some("compiler-cache"), "{job}");
            assert_eq!(
                configure["env"]["RUNNER_ENVIRONMENT"].as_str(),
                Some("${{ runner.environment }}"),
                "{job}"
            );
            let mode = if job == "cache-warm" {
                "read-write"
            } else {
                "read-only"
            };
            assert_eq!(
                configure["run"].as_str(),
                Some(format!("scripts/ci/compiler-cache-env.sh {family} {mode}").as_str()),
                "{job}"
            );
            let writer = body["env"]["AWS_ACCESS_KEY_ID"].as_str();
            if job == "cache-warm" {
                assert_eq!(body["environment"].as_str(), Some("sccache-writer"));
                assert_eq!(
                    writer,
                    Some("${{ secrets.SCCACHE_R2_WRITER_ACCESS_KEY_ID }}")
                );
                assert_eq!(
                    body["env"]["AWS_SECRET_ACCESS_KEY"].as_str(),
                    Some("${{ secrets.SCCACHE_R2_WRITER_SECRET_ACCESS_KEY }}")
                );
            } else {
                assert!(
                    !writer.is_some_and(|w| w.contains("WRITER")),
                    "{job}: only cache-warm gets the writer"
                );
                assert!(body["environment"].is_badvalue(), "{job}");
                assert!(
                    !body["env"]["AWS_SECRET_ACCESS_KEY"]
                        .as_str()
                        .is_some_and(|w| w.contains("WRITER")),
                    "{job}"
                );
            }
        }
    }
    assert_eq!(
        readers,
        cache_consumers(&workflow),
        "every compiler cache consumer selects a backend"
    );
}

#[test]
fn compiler_cache_env_selects_r2_only_for_credentialed_hosted_runners() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("scripts/ci/compiler-cache-env.sh");
    let secret = "not-a-real-secret-value";
    let run = |args: &[&str], vars: &[(&str, &str)]| {
        let temp = tempfile::tempdir().unwrap();
        let env_file = temp.path().join("env");
        let out_file = temp.path().join("out");
        std::fs::write(&env_file, "").unwrap();
        std::fs::write(&out_file, "").unwrap();
        let mut command = std::process::Command::new(&script);
        command
            .args(args)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("GITHUB_ENV", &env_file)
            .env("GITHUB_OUTPUT", &out_file)
            .env("RUNNER_TEMP", temp.path())
            .env("CARRICK_SCCACHE_R2_BUCKET", "carrick-sccache")
            .env(
                "CARRICK_SCCACHE_R2_ENDPOINT",
                "https://example.r2.cloudflarestorage.com",
            );
        for (key, value) in vars {
            command.env(key, value);
        }
        let output = command.output().unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!stdout.contains(secret) && !stderr.contains(secret));
        (
            output.status.code(),
            std::fs::read_to_string(&env_file).unwrap(),
            std::fs::read_to_string(&out_file).unwrap(),
            temp.path().join("carrick-sccache"),
        )
    };
    let creds = [
        ("AWS_ACCESS_KEY_ID", "id"),
        ("AWS_SECRET_ACCESS_KEY", secret),
    ];
    let hosted_creds = [creds[0], creds[1], ("RUNNER_ENVIRONMENT", "github-hosted")];

    // Fork pull requests: empty secrets keep the GitHub cache.
    let (code, env, out, dir) = run(
        &["linux-x64", "read-only"],
        &[
            ("AWS_ACCESS_KEY_ID", ""),
            ("AWS_SECRET_ACCESS_KEY", ""),
            ("RUNNER_ENVIRONMENT", "github-hosted"),
        ],
    );
    assert_eq!(code, Some(0));
    assert_eq!(out, "backend=gha\n");
    assert_eq!(env, format!("SCCACHE_DIR={}\n", dir.display()));

    // Self-hosted runners hash different absolute paths: never R2. They keep
    // a persistent per-runner cache and a per-job server socket (#938). The
    // socket is named for the run, attempt and job (#1264): a persistent
    // runner keeps $RUNNER_TEMP, so a socket a killed server left behind must
    // never be the next job's path.
    let local = tempfile::tempdir().unwrap();
    let root = local.path().display().to_string();
    let self_hosted = |job: &'static str| {
        run(
            &["darwin-hosted", "read-only"],
            &[
                creds[0],
                creds[1],
                ("RUNNER_ENVIRONMENT", "self-hosted"),
                ("RUNNER_NAME", "carrick-m4-ci-2"),
                ("HOME", "/nonexistent"),
                ("CARRICK_SCCACHE_LOCAL_ROOT", &root),
                ("GITHUB_RUN_ID", "41263666997"),
                ("GITHUB_RUN_ATTEMPT", "2"),
                ("GITHUB_JOB", job),
            ],
        )
    };
    let (code, env, out, temp_cache) = self_hosted("macos-build");
    assert_eq!(code, Some(0));
    assert_eq!(out, "backend=local\n");
    let dir = local.path().join("carrick-m4-ci-2");
    assert!(dir.is_dir());
    let socket = |env: &str| {
        env.lines()
            .find_map(|l| l.strip_prefix("SCCACHE_SERVER_UDS="))
            .unwrap()
            .to_owned()
    };
    let build_socket = socket(&env);
    assert_eq!(
        env,
        format!(
            "SCCACHE_DIR={}\nSCCACHE_CACHE_SIZE=15G\nSCCACHE_SERVER_UDS={build_socket}\nSCCACHE_ERROR_LOG={}.log\n",
            dir.display(),
            build_socket.strip_suffix(".sock").unwrap(),
        )
    );
    let prefix = temp_cache
        .with_file_name("sccache-41263666997-2-")
        .display()
        .to_string();
    assert!(
        build_socket.starts_with(&prefix) && build_socket.ends_with(".sock"),
        "{build_socket}"
    );
    let (_, unit_env, _, _) = self_hosted("macos-unit-a");
    assert_ne!(socket(&unit_env), build_socket, "each job its own socket");
    // Without the job identity a per-job socket can't be named; refuse.
    let (code, env, _, _) = run(
        &["darwin-hosted", "read-only"],
        &[
            ("RUNNER_ENVIRONMENT", "self-hosted"),
            ("RUNNER_NAME", "carrick-m4-ci-2"),
            ("HOME", "/nonexistent"),
            ("CARRICK_SCCACHE_LOCAL_ROOT", &root),
        ],
    );
    assert_ne!(code, Some(0));
    assert!(env.is_empty());

    // Without a runner name the directory would be shared; refuse instead.
    let (code, env, out, _) = run(
        &["darwin-hosted", "read-only"],
        &[("RUNNER_ENVIRONMENT", "self-hosted"), ("HOME", &root)],
    );
    assert_ne!(code, Some(0));
    assert!(env.is_empty() && out.is_empty());

    let (code, env, out, _) = run(&["linux-arm64", "read-only"], &hosted_creds);
    assert_eq!(code, Some(0));
    assert_eq!(out, "backend=r2\n");
    for line in [
        "SCCACHE_BUCKET=carrick-sccache",
        "SCCACHE_ENDPOINT=https://example.r2.cloudflarestorage.com",
        "SCCACHE_REGION=auto",
        "SCCACHE_S3_USE_SSL=true",
        "SCCACHE_S3_KEY_PREFIX=sccache/linux-arm64/",
        "SCCACHE_S3_RW_MODE=READ_ONLY",
    ] {
        assert!(env.lines().any(|l| l == line), "{line} in {env}");
    }
    assert!(
        !env.contains(secret),
        "credentials stay in the job env only"
    );

    let (_, env, _, _) = run(&["linux-x64", "read-write"], &hosted_creds);
    assert!(env.lines().any(|l| l == "SCCACHE_S3_RW_MODE=READ_WRITE"));

    for args in [["linux", "read-only"], ["linux-x64", "write"]] {
        let (code, _, out, _) = run(&args, &hosted_creds);
        assert_eq!(code, Some(2), "{args:?}");
        assert!(out.is_empty());
    }
}

/// Jobs that configure the compiler cache (`compiler-cache-env.sh`): the
/// population every cache-shape check below must cover, derived from the
/// workflow so a new compiling job is checked by name, never by a count.
fn cache_consumers(workflow: &yaml_rust2::Yaml) -> std::collections::BTreeSet<String> {
    workflow["jobs"]
        .as_hash()
        .unwrap()
        .iter()
        .filter(|(_, body)| {
            body["steps"].as_vec().is_some_and(|steps| {
                steps.iter().any(|s| {
                    s["run"]
                        .as_str()
                        .is_some_and(|r| r.starts_with("scripts/ci/compiler-cache-env.sh "))
                })
            })
        })
        .map(|(job, _)| job.as_str().unwrap().to_owned())
        .collect()
}

/// Every string in `value` that names an R2 secret.
fn r2_secret_references(value: &yaml_rust2::Yaml, found: &mut Vec<String>) {
    match value {
        yaml_rust2::Yaml::String(text) if text.contains("secrets.SCCACHE_R2_") => {
            found.push(text.clone());
        }
        yaml_rust2::Yaml::Array(items) => {
            for item in items {
                r2_secret_references(item, found);
            }
        }
        yaml_rust2::Yaml::Hash(map) => {
            for (key, item) in map {
                r2_secret_references(key, found);
                r2_secret_references(item, found);
            }
        }
        _ => {}
    }
}

#[test]
fn r2_reader_credentials_reach_only_hosted_compiling_jobs() {
    // #889 follow-up: workflow-level credentials reached every job, including
    // jobs that never compile and jobs on the persistent self-hosted Mac.
    let workflow = &load_ci_workflow_for_cache_warm();
    let mut workflow_refs = Vec::new();
    r2_secret_references(&workflow["env"], &mut workflow_refs);
    assert!(
        workflow_refs.is_empty(),
        "workflow-level: {workflow_refs:?}"
    );
    assert!(workflow["env"]["AWS_ACCESS_KEY_ID"].is_badvalue());
    assert!(workflow["env"]["AWS_SECRET_ACCESS_KEY"].is_badvalue());

    // A self-hosted runner is chosen only for same-repository PRs; the
    // credential expression must resolve empty exactly then.
    let hosted_only = |secret: &str| {
        format!(
            "${{{{ needs.changes.outputs.macos_runner == '\"macos-15\"' && secrets.{secret} || '' }}}}"
        )
    };
    let mut readers = std::collections::BTreeSet::new();
    for (job, body) in workflow["jobs"].as_hash().unwrap() {
        let job = job.as_str().unwrap();
        let compiles = body["steps"].as_vec().unwrap().iter().any(|step| {
            step["run"]
                .as_str()
                .is_some_and(|run| run.starts_with("scripts/ci/compiler-cache-env.sh "))
        });
        let mut refs = Vec::new();
        r2_secret_references(body, &mut refs);
        if job == "cache-warm" {
            assert!(refs.iter().all(|r| r.contains("_WRITER_")), "{refs:?}");
            continue;
        }
        if !compiles {
            assert!(refs.is_empty(), "{job} never compiles but sees {refs:?}");
            continue;
        }
        readers.insert(job.to_owned());
        assert_eq!(refs.len(), 2, "{job}: only the job-level pair: {refs:?}");
        let runner = body["runs-on"].as_str().unwrap();
        let (id, secret) = if runner.contains("macos_runner") {
            (
                hosted_only("SCCACHE_R2_ACCESS_KEY_ID"),
                hosted_only("SCCACHE_R2_SECRET_ACCESS_KEY"),
            )
        } else {
            assert!(
                !runner.contains("self-hosted") && !runner.contains("${{"),
                "{job}: {runner}"
            );
            (
                "${{ secrets.SCCACHE_R2_ACCESS_KEY_ID }}".to_owned(),
                "${{ secrets.SCCACHE_R2_SECRET_ACCESS_KEY }}".to_owned(),
            )
        };
        assert_eq!(
            body["env"]["AWS_ACCESS_KEY_ID"].as_str(),
            Some(id.as_str()),
            "{job}"
        );
        assert_eq!(
            body["env"]["AWS_SECRET_ACCESS_KEY"].as_str(),
            Some(secret.as_str()),
            "{job}"
        );
    }
    // cache-warm is the writer, checked above; every other consumer reads.
    let mut hosted_readers = cache_consumers(workflow);
    hosted_readers.remove("cache-warm");
    assert_eq!(
        readers, hosted_readers,
        "every hosted compiler cache reader"
    );
    for job in ["linked-issue", "commit-trailers", "actionlint", "ci-ok"] {
        assert!(workflow["jobs"][job]["env"]["AWS_ACCESS_KEY_ID"].is_badvalue());
    }
    // The self-hosted runner choice still lives in one place.
    assert!(
        workflow["jobs"]["changes"]["outputs"]["macos_runner"]
            .as_str()
            .unwrap()
            .ends_with("|| '\"macos-15\"' }}")
    );
}

/// Every R2 reader starts its server once sccache is installed and the
/// backend is chosen, before the job's first compile (#961): a lazily started
/// server fails the first compile when R2 has a transient fault.
#[test]
fn r2_jobs_start_the_compiler_cache_after_install_and_selection() {
    let workflow = &load_ci_workflow_for_cache_warm();
    let mut started = std::collections::BTreeSet::new();
    for (job, body) in workflow["jobs"].as_hash().unwrap() {
        let Some(steps) = body["steps"].as_vec() else {
            continue;
        };
        let position = |pred: &dyn Fn(&yaml_rust2::Yaml) -> bool| steps.iter().position(pred);
        let Some(configure) = position(&|s| {
            s["run"]
                .as_str()
                .is_some_and(|r| r.starts_with("scripts/ci/compiler-cache-env.sh "))
        }) else {
            continue;
        };
        // Every tool install goes through the pinned composite (#1873), which
        // takes bare names; versions live once in its table.
        let install = position(&|s| {
            s["uses"].as_str() == Some("./.github/actions/install-tools")
                && s["with"]["tools"]
                    .as_str()
                    .is_some_and(|t| t.split(',').any(|tool| tool.trim() == "sccache"))
        })
        .unwrap_or_else(|| panic!("{job:?}: no sccache install"));
        let starts: Vec<usize> = (0..steps.len())
            .filter(|&i| steps[i]["run"].as_str() == Some("scripts/ci/compiler-cache-start.sh"))
            .collect();
        assert_eq!(starts.len(), 1, "{job:?}: one compiler cache start");
        let start = starts[0];
        assert_eq!(
            steps[start]["if"].as_str(),
            Some("steps.compiler-cache.outputs.backend == 'r2'"),
            "{job:?}"
        );
        assert!(
            start > configure && start > install,
            "{job:?}: starts too early"
        );
        for step in &steps[configure.max(install) + 1..start] {
            assert_eq!(
                step["if"].as_str(),
                Some("steps.compiler-cache.outputs.backend == 'gha'"),
                "{job:?}: only the skipped GitHub cache restore may precede the start"
            );
        }
        started.insert(job.as_str().unwrap().to_owned());
    }
    assert_eq!(
        started,
        cache_consumers(workflow),
        "every compiler cache consumer starts its server"
    );
}

#[test]
fn compiler_cache_start_falls_back_only_on_transient_reader_faults() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("scripts/ci/compiler-cache-start.sh");
    // A stand-in for sccache: `--start-server` answers as STUB_START says and
    // every call is logged, so no test reaches a real bucket.
    let stub_dir = tempfile::tempdir().unwrap();
    let stub = stub_dir.path().join("sccache");
    carrick_test_support::executable::write_executable(
        &stub,
        "#!/bin/sh\n\
         echo \"$* idle=$SCCACHE_IDLE_TIMEOUT\" >> \"$STUB_LOG\"\n\
         [ \"$1\" = --start-server ] || exit 0\n\
         case \"$STUB_START\" in\n\
         ok) exit 0 ;;\n\
         denied) echo 'sccache: error: Server startup failed: cache storage failed to read: \
         PermissionDenied (permanent) at read => S3Error { code: \"AccessDenied\" }' >&2; exit 2 ;;\n\
         *) echo 'sccache: error: Server startup failed: cache storage failed to read: \
         Unexpected (temporary) at read => S3Error { code: \"InternalError\" }' >&2; exit 2 ;;\n\
         esac\n",
    );
    let run = |answer: &str, mode: &str, bin: &std::path::Path| {
        let temp = tempfile::tempdir().unwrap();
        let env_file = temp.path().join("env");
        std::fs::write(&env_file, "").unwrap();
        let output = std::process::Command::new(&script)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("GITHUB_ENV", &env_file)
            .env("SCCACHE_BUCKET", "carrick-sccache")
            .env("SCCACHE_S3_RW_MODE", mode)
            .env("CARRICK_SCCACHE_BIN", bin)
            .env("CARRICK_SCCACHE_RETRY_SECONDS", "0")
            .env("STUB_LOG", temp.path().join("calls"))
            .env("STUB_START", answer)
            .output()
            .unwrap();
        (
            output.status.code(),
            std::fs::read_to_string(&env_file).unwrap(),
            std::fs::read_to_string(temp.path().join("calls")).unwrap_or_default(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };

    let (code, env, calls, _) = run("ok", "READ_ONLY", &stub);
    assert_eq!(code, Some(0));
    assert_eq!(env, format!("RUSTC_WRAPPER={}\n", stub.display()));
    assert_eq!(
        calls, "--start-server idle=0\n",
        "started once, never idles out"
    );

    let (code, env, calls, _) = run("ok", "READ_WRITE", &stub);
    assert_eq!(code, Some(0));
    assert_eq!(env, format!("RUSTC_WRAPPER={}\n", stub.display()));
    assert_eq!(calls, "--start-server idle=0\n");

    // A transient R2 fault: one retry, then the reader compiles uncached.
    // Must not export RUSTC_WRAPPER on fallback.
    let (code, env, calls, stdout) = run("transient", "READ_ONLY", &stub);
    assert_eq!(code, Some(0));
    assert_eq!(env, "CARRICK_SCCACHE=0\n");
    assert!(
        !env.contains("RUSTC_WRAPPER"),
        "fallback must not export RUSTC_WRAPPER: {env}"
    );
    assert!(
        stdout.contains("::warning title=Compiler cache unavailable::"),
        "{stdout}"
    );
    assert_eq!(calls.matches("--start-server").count(), 2, "{calls}");

    // The writer exists to fill the cache; an uncached run is no use to it.
    let (code, env, _, _) = run("transient", "READ_WRITE", &stub);
    assert_ne!(code, Some(0));
    assert!(env.is_empty());

    // Refused credentials fail at once: no retry, no fallback.
    let (code, env, calls, _) = run("denied", "READ_ONLY", &stub);
    assert_ne!(code, Some(0));
    assert!(env.is_empty());
    assert_eq!(calls, "--start-server idle=0\n");

    // A missing binary is a workflow bug, never an outage to fall back from.
    let (code, env, _, _) = run("ok", "READ_ONLY", &stub_dir.path().join("absent"));
    assert_ne!(code, Some(0));
    assert!(env.is_empty());
}

/// #1264: a self-hosted runner keeps `$RUNNER_TEMP` and its daemonized
/// sccache server between jobs, so every job that configures the compiler
/// cache ends by stopping its own server (`just ci-cache-finish`), even when
/// an earlier step failed or the job was cancelled.
#[test]
fn every_compiler_cache_job_stops_its_server_at_job_end() {
    let workflow = &load_ci_workflow_for_cache_warm();
    let mut jobs = 0;
    for (job, body) in workflow["jobs"].as_hash().unwrap() {
        let Some(steps) = body["steps"].as_vec() else {
            continue;
        };
        let configures = steps.iter().any(|s| {
            s["run"]
                .as_str()
                .is_some_and(|r| r.starts_with("scripts/ci/compiler-cache-env.sh "))
        });
        if !configures {
            continue;
        }
        jobs += 1;
        assert!(
            steps.iter().any(|s| {
                s["run"].as_str() == Some("just ci-cache-finish")
                    && s["if"].as_str().is_some_and(|c| c.contains("always()"))
            }),
            "{job:?}: no `if: always()` step running `just ci-cache-finish`"
        );
        assert!(
            !steps
                .iter()
                .any(|s| s["run"].as_str() == Some("just build-cache")),
            "{job:?}: job end must stop the server, not only print statistics"
        );
    }
    assert!(jobs > 0, "no compiler-cache jobs found");
}

/// #1264 reopened: a leased step runs in its own session, and the lease
/// supervisor kills and reaps it when the step ends, so an sccache server a
/// leased rustc wrapper started died with the step and left its socket. Each
/// job that can use the self-hosted local backend starts its server once,
/// outside any lease, before its first leased step.
#[test]
fn local_compiler_cache_server_starts_once_before_any_leased_step() {
    let workflow = &load_ci_workflow_for_cache_warm();
    let mut jobs = 0;
    for (job, body) in workflow["jobs"].as_hash().unwrap() {
        let Some(steps) = body["steps"].as_vec() else {
            continue;
        };
        let run = |s: &yaml_rust2::Yaml| s["run"].as_str().unwrap_or_default().to_owned();
        let Some(r2) = steps
            .iter()
            .position(|s| run(s) == "scripts/ci/compiler-cache-start.sh")
        else {
            continue;
        };
        jobs += 1;
        let local: Vec<usize> = (0..steps.len())
            .filter(|&i| run(&steps[i]) == "scripts/ci/compiler-cache-start-local.sh")
            .collect();
        assert_eq!(local.len(), 1, "{job:?}: one local server start");
        let local = local[0];
        assert_eq!(
            steps[local]["if"].as_str(),
            Some("steps.compiler-cache.outputs.backend == 'local'"),
            "{job:?}"
        );
        assert!(local > r2, "{job:?}: after sccache install and selection");
        if let Some(leased) = steps.iter().position(|s| run(s).starts_with("just lease ")) {
            assert!(
                local < leased,
                "{job:?}: started outside and before any lease"
            );
        }
    }
    assert!(jobs > 0);
}

/// The local start leaves a live server alone, removes a socket no server
/// answers, and starts one otherwise.
#[test]
fn local_compiler_cache_start_replaces_only_a_stale_socket() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("calls");
    let fake = dir.path().join("sccache");
    // `--show-stats` succeeds only when $FAKE_LIVE exists.
    carrick_test_support::executable::write_executable(
        &fake,
        format!(
            "#!/bin/sh\necho \"$*\" >> {}\ncase \"$1\" in --show-stats) [ -e \"$FAKE_LIVE\" ];; --start-server) exit 0;; esac\n",
            log.display()
        ),
    );
    let socket = dir.path().join("job.sock");
    let live = dir.path().join("live");
    let start = |calls: &str| {
        let _ = std::fs::remove_file(&log);
        let env_file = dir.path().join("github.env");
        std::fs::write(&env_file, "").unwrap();
        let out = std::process::Command::new(root.join("scripts/ci/compiler-cache-start-local.sh"))
            .env("GITHUB_ENV", &env_file)
            .env("CARRICK_SCCACHE_BIN", &fake)
            .env("SCCACHE_SERVER_UDS", &socket)
            .env("FAKE_LIVE", &live)
            .env("CARRICK_XTASK_BIN", env!("CARGO_BIN_EXE_carrick-xtask"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(std::fs::read_to_string(&log).unwrap(), calls);
        assert_eq!(
            std::fs::read_to_string(&env_file).unwrap(),
            format!("RUSTC_WRAPPER={}\n", fake.display())
        );
    };
    // A server answers: left running, not restarted.
    std::fs::write(&live, "").unwrap();
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    start("--show-stats\n");
    drop(listener);
    assert!(socket.exists());
    // A socket no server answers is stale: removed, then a server starts.
    std::fs::remove_file(&live).unwrap();
    std::fs::remove_file(&socket).unwrap();
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    start("--start-server\n");
    assert!(
        !socket.exists(),
        "the fake doesn't create one; the stale one is gone"
    );
    // No socket: a server starts.
    start("--start-server\n");
}

/// The job server alone logs (to SCCACHE_ERROR_LOG): two sccache hangs on carrick-m4 on 2026-11-15
/// left nothing to read. Clients never get a level, which would make every rustc call log to stderr.
#[test]
fn local_compiler_cache_server_alone_gets_a_log_level() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("calls");
    let fake = dir.path().join("sccache");
    carrick_test_support::executable::write_executable(
        &fake,
        format!(
            "#!/bin/sh\necho \"$1 level=${{SCCACHE_LOG:-none}}\" >> {}\n",
            log.display()
        ),
    );
    let start = |error_log: Option<&std::path::Path>| {
        let _ = std::fs::remove_file(&log);
        let socket = dir.path().join("job.sock");
        let _ = std::fs::remove_file(&socket);
        let env_file = dir.path().join("github.env");
        std::fs::write(&env_file, "").unwrap();
        let mut command =
            std::process::Command::new(root.join("scripts/ci/compiler-cache-start-local.sh"));
        command
            .env("GITHUB_ENV", &env_file)
            .env("CARRICK_SCCACHE_BIN", &fake)
            .env("SCCACHE_SERVER_UDS", &socket)
            .env("CARRICK_XTASK_BIN", env!("CARGO_BIN_EXE_carrick-xtask"))
            .env_remove("SCCACHE_LOG")
            .env_remove("SCCACHE_ERROR_LOG");
        if let Some(path) = error_log {
            command.env("SCCACHE_ERROR_LOG", path);
        }
        let out = command.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(&env_file).unwrap(),
            format!("RUSTC_WRAPPER={}\n", fake.display())
        );
        std::fs::read_to_string(&log).unwrap()
    };
    assert_eq!(
        start(Some(&dir.path().join("job.log"))),
        "--start-server level=info\n"
    );
    assert_eq!(start(None), "--start-server level=none\n");
}

/// Two callers must share one server even when the first start is still binding.
#[test]
fn concurrent_local_cache_starts_share_one_server() {
    use std::io::Write;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("sccache");
    let source = dir.path().join("fake.rs");
    std::fs::write(
        &source,
        r#"
use std::io::{BufRead, Write};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
fn main() {
    let socket = std::env::var("SCCACHE_SERVER_UDS").unwrap();
    match std::env::args().nth(1).unwrap().as_str() {
        "--show-stats" => {
            // Record use of CARRICK_SCCACHE_BIN on the already-live path.
            std::fs::write(format!("{socket}.stats"), "configured binary").unwrap();
        }
        "--start-server" => {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .arg("serve").stdout(Stdio::piped()).spawn().unwrap();
            let mut ready = String::new();
            std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut ready).unwrap();
            assert_eq!(ready, "ready\n");
        }
        "serve" => {
            // Bound fixture lifetime even if the parent test panics.
            std::thread::spawn(|| {
                std::thread::sleep(std::time::Duration::from_secs(10));
                std::process::exit(1);
            });
            std::fs::create_dir(format!("{socket}.starting")).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(1));
            let listener = UnixListener::bind(&socket).unwrap();
            println!("ready");
            std::io::stdout().flush().unwrap();
            for conn in listener.incoming() {
                let mut conn = conn.unwrap();
                // The readiness probe connects and immediately closes. Darwin can
                // reject SO_RCVTIMEO on that disconnected peer with EINVAL. The
                // process-wide watchdog above bounds every read, including stop.
                let mut line = String::new();
                std::io::BufReader::new(&mut conn).read_line(&mut line).unwrap();
                if line == "stop\n" { break; }
            }
        }
        _ => panic!("unexpected command"),
    }
}
"#,
    )
    .unwrap();
    assert!(
        std::process::Command::new("rustc")
            .arg(&source)
            .arg("-o")
            .arg(&fake)
            .status()
            .unwrap()
            .success()
    );
    let socket = dir.path().join("job.sock");
    let env_first = dir.path().join("first.env");
    let env_second = dir.path().join("second.env");
    std::fs::write(&env_first, "").unwrap();
    std::fs::write(&env_second, "").unwrap();
    let spawn = |env_file: &std::path::Path| {
        std::process::Command::new(root.join("scripts/ci/compiler-cache-start-local.sh"))
            .env("GITHUB_ENV", env_file)
            .env("CARRICK_XTASK_BIN", env!("CARGO_BIN_EXE_carrick-xtask"))
            .env("CARRICK_SCCACHE_BIN", &fake)
            .env("SCCACHE_SERVER_UDS", &socket)
            .spawn()
            .unwrap()
    };
    // Begin with a real stale socket, as left by a cancelled CI step. Both
    // concurrent callers must still succeed and share the one new daemon;
    // its exclusive .starting directory rejects a second daemon invocation.
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    let mut first = spawn(&env_first);
    let mut second = spawn(&env_second);
    assert!(first.wait().unwrap().success());
    assert!(second.wait().unwrap().success());
    assert_eq!(
        std::fs::read_to_string(&env_first).unwrap(),
        format!("RUSTC_WRAPPER={}\n", fake.display())
    );
    assert_eq!(
        std::fs::read_to_string(&env_second).unwrap(),
        format!("RUSTC_WRAPPER={}\n", fake.display())
    );
    assert!(socket.exists());
    assert_eq!(
        std::fs::read_to_string(format!("{}.stats", socket.display())).unwrap(),
        "configured binary"
    );
    std::os::unix::net::UnixStream::connect(&socket)
        .unwrap()
        .write_all(b"stop\n")
        .unwrap();
}

#[test]
fn cargo_registry_cache_is_keyed_on_all_lockfiles_and_published_by_cache_warm() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let action_text =
        std::fs::read_to_string(root.join(".github/actions/prepare-cargo/action.yml")).unwrap();
    let action = &yaml_rust2::YamlLoader::load_from_str(&action_text).unwrap()[0];
    let action_steps = action["runs"]["steps"].as_vec().unwrap();

    let restore_index = action_steps
        .iter()
        .position(|step| {
            step["uses"]
                .as_str()
                .is_some_and(|uses| uses.starts_with("actions/cache/restore@"))
        })
        .expect("prepare-cargo must restore the shared Cargo registry cache");
    let fetch_index = action_steps
        .iter()
        .position(|step| {
            step["run"]
                .as_str()
                .is_some_and(|run| run.contains("check-fixture-lockfiles.sh --prepare"))
        })
        .expect("prepare-cargo must run check-fixture-lockfiles.sh --prepare");
    assert!(
        restore_index < fetch_index,
        "prepare-cargo must restore the shared registry cache before fetching"
    );
    assert!(
        action_steps.iter().all(|step| {
            !step["uses"]
                .as_str()
                .is_some_and(|uses| uses.starts_with("actions/cache@"))
        }),
        "prepare-cargo must use explicit restore/save actions, never actions/cache@"
    );

    let restore = &action_steps[restore_index];
    let restore_key = restore["with"]["key"].as_str().unwrap();
    assert!(
        restore_key.starts_with("cargo-registry-v1-"),
        "unexpected registry cache key: {restore_key}"
    );
    for expected_glob in [
        "'Cargo.lock'",
        "'conformance-probes/**/Cargo.lock'",
        "'crates/**/Cargo.lock'",
        "'fixtures/**/Cargo.lock'",
        "'fuzz/**/Cargo.lock'",
        "'scripts/**/Cargo.lock'",
    ] {
        assert!(
            restore_key.contains(expected_glob),
            "registry cache key must include {expected_glob}: {restore_key}"
        );
    }
    assert_eq!(
        restore["with"]["restore-keys"].as_str().map(str::trim),
        Some("cargo-registry-v1-")
    );
    let restore_path = restore["with"]["path"].as_str().unwrap();
    assert!(restore_path.contains("/registry/cache"), "{restore_path}");
    assert!(restore_path.contains("/registry/index"), "{restore_path}");

    let fetch_run = action_steps[fetch_index]["run"].as_str().unwrap();
    assert!(
        !fetch_run.contains("CARGO_NET_RETRY=0"),
        "prepare-cargo must not disable Cargo network retries"
    );

    let save_index = action_steps
        .iter()
        .position(|step| {
            step["uses"]
                .as_str()
                .is_some_and(|uses| uses.starts_with("actions/cache/save@"))
        })
        .expect(
            "prepare-cargo must publish the shared Cargo registry cache from trusted cache-warm",
        );
    assert!(
        fetch_index < save_index,
        "prepare-cargo must prefetch all lockfiles before saving the registry cache"
    );
    let save = &action_steps[save_index];
    assert_eq!(
        save["with"]["key"].as_str(),
        Some(restore_key),
        "save key must match restore key"
    );
    assert_eq!(
        save["with"]["path"].as_str(),
        Some(restore_path),
        "save path must match restore path"
    );
    assert_eq!(
        action["inputs"]["save-registry-cache"]["default"].as_str(),
        Some("true"),
        "prepare-cargo must declare save-registry-cache input defaulting to true"
    );
    let save_if = save["if"].as_str().unwrap();
    for required_guard in [
        "refs/heads/main",
        "'schedule'",
        "'workflow_dispatch'",
        "github.job == 'cache-warm'",
        "runner.os == 'Linux'",
        "runner.arch == 'X64'",
        "inputs.save-registry-cache == 'true'",
        "steps.registry-cache.outputs.cache-hit != 'true'",
    ] {
        assert!(
            save_if.contains(required_guard),
            "save step must be gated on {required_guard}: {save_if}"
        );
    }

    let ci = load_ci_workflow_for_cache_warm();
    let warm_steps = ci["jobs"]["cache-warm"]["steps"].as_vec().unwrap();
    let prepare_step = warm_steps
        .iter()
        .find(|step| step["uses"].as_str() == Some("./.github/actions/prepare-cargo"))
        .expect("cache-warm must run prepare-cargo to prefetch and publish the registry cache");
    assert_eq!(
        prepare_step["with"]["save-registry-cache"].as_str(),
        Some("${{ matrix.save-registry }}"),
        "cache-warm must pass matrix.save-registry so only one linux-x64 shard saves"
    );
    let matrix = ci["jobs"]["cache-warm"]["strategy"]["matrix"]["include"]
        .as_vec()
        .unwrap();
    let registry_savers: Vec<_> = matrix
        .iter()
        .filter(|entry| entry["save-registry"].as_bool() == Some(true))
        .collect();
    assert_eq!(
        registry_savers.len(),
        1,
        "exactly one cache-warm shard publishes the shared Cargo registry cache"
    );
    assert_eq!(registry_savers[0]["family"].as_str(), Some("linux-x64"));
    assert_eq!(registry_savers[0]["shard"].as_str(), Some("tests"));
}

/// #3705: FreeBSD's archive.freebsd.org throttled to ~70 KB/s in dispatch run
/// 47642791752 and hit curl's 600s timeout 3 times (30.0m wasted) before
/// falling back to Carrick's pinned GitHub release mirror (8s). Put our pinned
/// GitHub release mirror first while keeping sha256 verification and fallbacks.
#[test]
fn ci_freebsd_sysroot_tries_github_release_mirror_before_freebsd_archive() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let justfile = std::fs::read_to_string(root.join("justfile")).unwrap();
    let body = justfile
        .split("ci-freebsd-sysroot:")
        .nth(1)
        .expect("ci-freebsd-sysroot recipe missing")
        .split("\n\n")
        .next()
        .unwrap();
    let gh_pos = body
        .find("https://github.com/carrick-sh/carrick/releases/download/ci-sysroot-freebsd-")
        .expect("pinned GitHub release mirror missing");
    let archive_pos = body
        .find("https://archive.freebsd.org/old-releases/amd64/")
        .expect("upstream archive.freebsd.org fallback missing");
    assert!(
        gh_pos < archive_pos,
        "pinned GitHub release mirror must precede archive.freebsd.org in ci-freebsd-sysroot"
    );
    assert!(
        body.contains("sha256sum -c --quiet -"),
        "ci-freebsd-sysroot must keep sha256 verification"
    );
}

/// #3705: `scripts/ci/cache-warm.sh` partitions the compilation union across
/// bounded shards (3 linux-x64, 3 darwin-hosted, 1 linux-arm64), preserves the
/// full compile union, and refuses unknown or mismatched (family, shard) pairs.
#[test]
fn cache_warm_script_dispatches_all_shards_and_refuses_unknown_pairs() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("scripts/ci/cache-warm.sh");
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let log = dir.path().join("calls.log");
    for tool in ["just", "cargo"] {
        let stub = bin.join(tool);
        carrick_test_support::executable::write_executable(
            &stub,
            format!(
                "#!/usr/bin/env bash\n\
                 printf '{tool} %s | XTASK=%s | CC_FBSD=%s | CFLAGS_FBSD=%s | RELEASE_DA=%s | TARGET_DIR=%s\\n' \
                 \"$*\" \"${{CARRICK_XTASK_BIN:-}}\" \"${{CC_x86_64_unknown_freebsd:-}}\" \
                 \"${{CFLAGS_x86_64_unknown_freebsd:-}}\" \"${{CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS:-}}\" \
                 \"${{CARGO_TARGET_DIR:-}}\" >> '{}'\n",
                log.display()
            ),
        );
    }
    let path_env = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let run_shard = |args: &[&str]| {
        let _ = std::fs::remove_file(&log);
        let out = std::process::Command::new(&script)
            .args(args)
            .current_dir(dir.path())
            .env_clear()
            .env("PATH", &path_env)
            .env("FBSD_MAJOR", "14")
            .env("FBSD_SYSROOT", "/tmp/fbsd-sysroot")
            .output()
            .unwrap();
        let recorded = std::fs::read_to_string(&log).unwrap_or_default();
        (
            out.status.code(),
            recorded,
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    // linux-x64 shards: union covers every cross, native, and test-batch target.
    let (code, linux_cross, stderr) = run_shard(&["linux-x64", "cross"]);
    assert_eq!(code, Some(0), "linux-x64/cross failed: {stderr}");
    for expected in [
        "just check-kernel-portable",
        "just check-linux",
        "just check-freebsd | XTASK= | CC_FBSD=clang | CFLAGS_FBSD=--target=x86_64-unknown-freebsd14 --sysroot=/tmp/fbsd-sysroot",
        "just check-netbsd",
        "just cross-check-macos",
        "just check-fuzz",
        "just doc",
    ] {
        assert!(
            linux_cross.contains(expected),
            "missing `{expected}` in:\n{linux_cross}"
        );
    }
    assert!(
        !linux_cross.contains("ci-freebsd-sysroot") && !linux_cross.contains("ci-netbsd-sysroot"),
        "sysroots are restored/fetched in dedicated cached workflow steps, not unconditionally inside cache-warm.sh"
    );

    let (code, linux_native, stderr) = run_shard(&["linux-x64", "native"]);
    assert_eq!(code, Some(0), "linux-x64/native failed: {stderr}");
    for expected in [
        "just ci-prebuild-xtask",
        "just check",
        "just test-loom --no-run",
        "just test-kernel-semantics --no-run",
        "cargo test --locked --offline --no-run -p carrick-host-linux",
        "cargo test --locked --offline --no-run -p carrick-softcpu-x86 --lib --tests",
        "cargo test --locked --offline --no-run -p carrick-x86-cpl0-host",
        "just clippy",
    ] {
        assert!(
            linux_native.contains(expected),
            "missing `{expected}` in:\n{linux_native}"
        );
    }

    let (code, linux_tests, stderr) = run_shard(&["linux-x64", "tests"]);
    assert_eq!(code, Some(0), "linux-x64/tests failed: {stderr}");
    let xtask_bin = format!("{}/target/debug/carrick-xtask", dir.path().display());
    for expected in [
        "just ci-prebuild-xtask",
        &format!("just xtask test-batch --no-run test | XTASK={xtask_bin}"),
        &format!("just xtask test-batch --no-run test-integration | XTASK={xtask_bin}"),
        &format!("just ci-build-xtask-tests | XTASK={xtask_bin}"),
    ] {
        assert!(
            linux_tests.contains(expected),
            "missing `{expected}` in:\n{linux_tests}"
        );
    }
    assert!(
        linux_tests
            .lines()
            .last()
            .unwrap()
            .starts_with("just ci-build-xtask-tests "),
        "linux-x64/tests must end with ci-build-xtask-tests"
    );

    // darwin-hosted shards: build, unit, integration.
    let (code, darwin_build, stderr) = run_shard(&["darwin-hosted", "build"]);
    assert_eq!(code, Some(0), "darwin-hosted/build failed: {stderr}");
    for expected in ["just build", "just doc", "just check"] {
        assert!(
            darwin_build.contains(expected),
            "missing `{expected}` in:\n{darwin_build}"
        );
    }

    let (code, darwin_unit, stderr) = run_shard(&["darwin-hosted", "unit"]);
    assert_eq!(code, Some(0), "darwin-hosted/unit failed: {stderr}");
    for expected in [
        "just ci-prebuild-xtask",
        &format!("just xtask test-batch --no-run test | XTASK={xtask_bin}"),
    ] {
        assert!(
            darwin_unit.contains(expected),
            "missing `{expected}` in:\n{darwin_unit}"
        );
    }

    let (code, darwin_integration, stderr) = run_shard(&["darwin-hosted", "integration"]);
    assert_eq!(code, Some(0), "darwin-hosted/integration failed: {stderr}");
    for expected in [
        "just ci-prebuild-xtask",
        &format!("just xtask test-batch --no-run test-integration | XTASK={xtask_bin}"),
        &format!("just clippy | XTASK={xtask_bin}"),
        &format!("just test-xtask --no-run | XTASK={xtask_bin}"),
    ] {
        assert!(
            darwin_integration.contains(expected),
            "missing `{expected}` in:\n{darwin_integration}"
        );
    }

    // linux-arm64 shard: all.
    let (code, arm_all, stderr) = run_shard(&["linux-arm64", "all"]);
    assert_eq!(code, Some(0), "linux-arm64/all failed: {stderr}");
    for expected in [
        "just ci-prebuild-xtask",
        "cargo check --locked --offline -p carrick-kernel-example --tests",
        "cargo build --locked --offline -p carrick-kernel-example --tests",
        "cargo test --locked --offline --no-run -p carrick-kernel-example --tests",
        "cargo test --locked --offline --no-run -p carrick-el1-linux --lib",
        &format!("just xtask test-batch --no-run test | XTASK={xtask_bin}"),
    ] {
        assert!(
            arm_all.contains(expected),
            "missing `{expected}` in:\n{arm_all}"
        );
    }

    // linux-arm64 shard: soft (#4173).
    let (code, arm_soft, stderr) = run_shard(&["linux-arm64", "soft"]);
    assert_eq!(code, Some(0), "linux-arm64/soft failed: {stderr}");
    assert!(
        arm_soft.contains(
            "cargo test --locked --offline --release --no-run -p carrick-softcpu-aarch64 -p carrick-host-jit -p carrick-softcpu-aarch64-host | XTASK= | CC_FBSD= | CFLAGS_FBSD= | RELEASE_DA=true | TARGET_DIR="
        ),
        "linux-arm64/soft must warm exact release+debug-assertions soft-aarch64-native union:\n{arm_soft}"
    );

    // No shard may override CARGO_TARGET_DIR (cache keys must match consumers).
    for recorded in [
        &linux_cross,
        &linux_native,
        &linux_tests,
        &darwin_build,
        &darwin_unit,
        &darwin_integration,
        &arm_all,
        &arm_soft,
    ] {
        assert!(
            recorded.lines().all(|l| l.ends_with("TARGET_DIR=")),
            "shard set CARGO_TARGET_DIR:\n{recorded}"
        );
    }

    // Negative witnesses: refuse missing args, unknown families, unknown shards,
    // and mismatched (family, shard) pairs without running any build command.
    for bad in [
        &[][..],
        &["linux-x64"][..],
        &["linux-x64", "bogus"][..],
        &["darwin-hosted", "cross"][..],
        &["linux-arm64", "tests"][..],
        &["freebsd", "all"][..],
    ] {
        let (code, recorded, _stderr) = run_shard(bad);
        assert_eq!(code, Some(2), "expected exit 2 for {bad:?}");
        assert!(
            recorded.is_empty(),
            "refused invocation {bad:?} must not execute just or cargo:\n{recorded}"
        );
    }
}

/// #3705: verifies the sharded cache-warm workflow matrix, cross-only apt and
/// sysroot cache restores (never duplicating cross-check-*'s sysroot save),
/// and timeout budget.
#[test]
fn cache_warm_matrix_shards_cross_sysroots_and_preserves_trust_boundary() {
    let workflow = load_ci_workflow_for_cache_warm();
    let warmer = &workflow["jobs"]["cache-warm"];
    assert_eq!(warmer["environment"].as_str(), Some("sccache-writer"));
    assert_eq!(warmer["timeout-minutes"].as_i64(), Some(90));

    let entries = warmer["strategy"]["matrix"]["include"].as_vec().unwrap();
    let actual_pairs: std::collections::BTreeSet<(&str, &str, &str)> = entries
        .iter()
        .map(|e| {
            (
                e["family"].as_str().unwrap(),
                e["shard"].as_str().unwrap(),
                e["runner"].as_str().unwrap(),
            )
        })
        .collect();
    let expected_pairs = std::collections::BTreeSet::from([
        ("linux-x64", "cross", "ubuntu-latest"),
        ("linux-x64", "native", "ubuntu-latest"),
        ("linux-x64", "tests", "ubuntu-latest"),
        ("darwin-hosted", "build", "macos-15"),
        ("darwin-hosted", "unit", "macos-15"),
        ("darwin-hosted", "integration", "macos-15"),
        ("linux-arm64", "all", "ubuntu-24.04-arm"),
        ("linux-arm64", "soft", "ubuntu-24.04-arm"),
    ]);
    assert_eq!(actual_pairs, expected_pairs);
    let arm_soft = entries
        .iter()
        .find(|e| {
            e["family"].as_str() == Some("linux-arm64") && e["shard"].as_str() == Some("soft")
        })
        .expect("cache-warm must include linux-arm64/soft shard");
    assert_eq!(arm_soft["cache-size"].as_str(), Some("512M"));
    assert_eq!(arm_soft["gha-save"].as_bool(), Some(false));
    assert_eq!(arm_soft["save-registry"].as_bool(), Some(false));

    let steps = warmer["steps"].as_vec().unwrap();
    // Cross toolchain apt restore/install and BSD sysroot restore/fetch run ONLY
    // on linux-x64/cross so native/tests shards skip mirror dependencies.
    let fbsd_restore = steps
        .iter()
        .find(|s| s["id"].as_str() == Some("fbsd-sysroot"))
        .expect("cache-warm must restore cached FreeBSD sysroot on linux-x64/cross");
    assert_eq!(
        fbsd_restore["if"].as_str(),
        Some("matrix.family == 'linux-x64' && matrix.shard == 'cross'")
    );
    assert!(
        fbsd_restore["uses"]
            .as_str()
            .is_some_and(|u| u.starts_with("actions/cache/restore@"))
    );
    assert_eq!(
        fbsd_restore["with"]["key"].as_str(),
        Some("freebsd-sysroot-${{ env.FBSD_VERSION }}")
    );
    let fbsd_fetch = steps
        .iter()
        .find(|s| s["run"].as_str() == Some("just ci-freebsd-sysroot"))
        .expect("cache-warm must fetch FreeBSD sysroot on cache miss");
    assert_eq!(
        fbsd_fetch["if"].as_str(),
        Some(
            "matrix.family == 'linux-x64' && matrix.shard == 'cross' && steps.fbsd-sysroot.outputs.cache-hit != 'true'"
        )
    );

    let nbsd_restore = steps
        .iter()
        .find(|s| s["id"].as_str() == Some("nbsd-sysroot"))
        .expect("cache-warm must restore cached NetBSD sysroot on linux-x64/cross");
    assert_eq!(
        nbsd_restore["if"].as_str(),
        Some("matrix.family == 'linux-x64' && matrix.shard == 'cross'")
    );
    assert!(
        nbsd_restore["uses"]
            .as_str()
            .is_some_and(|u| u.starts_with("actions/cache/restore@"))
    );
    assert_eq!(
        nbsd_restore["with"]["key"].as_str(),
        Some("netbsd-authority-sysroot-${{ env.NBSD_VERSION }}")
    );
    let nbsd_fetch = steps
        .iter()
        .find(|s| s["run"].as_str() == Some("just ci-netbsd-sysroot"))
        .expect("cache-warm must fetch NetBSD sysroot on cache miss");
    assert_eq!(
        nbsd_fetch["if"].as_str(),
        Some(
            "matrix.family == 'linux-x64' && matrix.shard == 'cross' && steps.nbsd-sysroot.outputs.cache-hit != 'true'"
        )
    );

    // Cross apt install is also gated to linux-x64/cross only.
    let apt_install = steps
        .iter()
        .find(|s| {
            s["run"]
                .as_str()
                .is_some_and(|r| r.contains("apt-cached-install.sh"))
        })
        .expect("cache-warm must install cross compilers on linux-x64/cross");
    assert_eq!(
        apt_install["if"].as_str(),
        Some("matrix.family == 'linux-x64' && matrix.shard == 'cross'")
    );

    // cache-warm must not save sysroot caches (cross-check-freebsd / cross-check-netbsd
    // own those cache keys in the same main run).
    let sysroot_saves = steps
        .iter()
        .filter(|s| {
            s["uses"]
                .as_str()
                .is_some_and(|u| u.starts_with("actions/cache/save@"))
                && s["with"]["key"]
                    .as_str()
                    .is_some_and(|k| k.contains("sysroot"))
        })
        .count();
    assert_eq!(sysroot_saves, 0);
}

#[test]
fn live_unpatched_ci_workflow_fails_sharded_cache_warm_contract() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let patch = root.join(CACHE_WARM_PATCH_PATH);
    if patch.exists() && !patch_already_applied(&root, &patch) {
        let text = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
        let workflow = &yaml_rust2::YamlLoader::load_from_str(&text).unwrap()[0];
        let entries = workflow["jobs"]["cache-warm"]["strategy"]["matrix"]["include"]
            .as_vec()
            .unwrap();
        assert_eq!(
            entries.len(),
            3,
            "live unpatched ci.yml still has monolithic 3-entry cache-warm until director applies the patch"
        );
    }
}

/// #3716: every CI job that starts sccache must export `RUSTC_WRAPPER=sccache`
/// into `$GITHUB_ENV` before any bare `cargo` command runs, so jobs like
/// `x86-host-tests`, `x86-soft-tests`, `soft-aarch64-native`, and
/// `cross-check-linux` do not bypass sccache. Failed or fallback starts must
/// never export `RUSTC_WRAPPER`.
#[test]
fn every_ci_job_starting_sccache_exports_rustc_wrapper_to_bare_cargo() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let workflow = load_ci_workflow_for_cache_warm();
    let consumers = cache_consumers(&workflow);

    // Part A: workflow ordering witness. Every compiler-cache consumer job in
    // ci.yml that invokes bare `cargo` must start sccache via both start
    // scripts before its first bare `cargo` step.
    let mut bare_cargo_jobs = std::collections::BTreeSet::new();
    for (job, body) in workflow["jobs"].as_hash().unwrap() {
        let job = job.as_str().unwrap();
        if !consumers.contains(job) {
            continue;
        }
        let Some(steps) = body["steps"].as_vec() else {
            continue;
        };
        let bare_cargo_steps: Vec<usize> = steps
            .iter()
            .enumerate()
            .filter_map(|(idx, step)| {
                let run = step["run"].as_str()?;
                let has_bare_cargo = run.lines().any(|line| {
                    let trimmed = line.trim();
                    !trimmed.is_empty()
                        && !trimmed.starts_with('#')
                        && !trimmed.contains("just ")
                        && (trimmed.starts_with("cargo ") || trimmed.contains(" cargo "))
                });
                has_bare_cargo.then_some(idx)
            })
            .collect();
        if bare_cargo_steps.is_empty() {
            continue;
        }
        bare_cargo_jobs.insert(job.to_owned());
        let r2_start = steps
            .iter()
            .position(|s| s["run"].as_str() == Some("scripts/ci/compiler-cache-start.sh"))
            .unwrap_or_else(|| panic!("{job}: missing compiler-cache-start.sh"));
        let local_start = steps
            .iter()
            .position(|s| s["run"].as_str() == Some("scripts/ci/compiler-cache-start-local.sh"))
            .unwrap_or_else(|| panic!("{job}: missing compiler-cache-start-local.sh"));
        let first_cargo = bare_cargo_steps[0];
        assert!(
            r2_start < first_cargo && local_start < first_cargo,
            "{job}: bare `cargo` at step {first_cargo} precedes sccache start (r2={r2_start}, local={local_start})"
        );
    }
    for expected in [
        "cross-check-linux",
        "soft-aarch64-native",
        "x86-host-tests",
        "x86-soft-tests",
    ] {
        assert!(
            bare_cargo_jobs.contains(expected),
            "expected bare-cargo job `{expected}` in {bare_cargo_jobs:?}"
        );
    }

    // Part B: production-entry end-to-end witness. Execute both start scripts
    // with CARRICK_SCCACHE_BIN unset (putting a stub `sccache` on PATH, as CI
    // does), verify `$GITHUB_ENV` receives `RUSTC_WRAPPER=sccache`, and run a
    // real bare `cargo check --locked --offline` with only `$GITHUB_ENV`
    // applied to prove Cargo actually invokes the wrapper.
    let temp = tempfile::tempdir().unwrap();
    let bin = temp.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let stub = bin.join("sccache");
    let wrapper_log = temp.path().join("wrapper.log");
    carrick_test_support::executable::write_executable(
        &stub,
        "#!/bin/sh\n\
         case \"$1\" in\n\
           --start-server|--show-stats)\n\
             [ \"${STUB_FAIL:-0}\" = 1 ] && { echo 'sccache: error: Server startup failed: Unexpected (temporary) at read => S3Error { code: \"InternalError\" }' >&2; exit 2; }\n\
             exit 0 ;;\n\
           --stop-server) exit 0 ;;\n\
         esac\n\
         printf 'wrapped %s\\n' \"$*\" >> \"$WRAPPER_LOG\"\n\
         exec \"$@\"\n",
    );
    let crate_dir = temp.path().join("crate");
    std::fs::create_dir_all(crate_dir.join("src")).unwrap();
    std::fs::write(
        crate_dir.join("Cargo.toml"),
        "[workspace]\n[package]\nname = \"wrapper-witness\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        crate_dir.join("Cargo.lock"),
        "version = 4\n[[package]]\nname = \"wrapper-witness\"\nversion = \"0.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        crate_dir.join("src/lib.rs"),
        "pub fn witness() -> u32 { 7 }\n",
    )
    .unwrap();

    let path_with_stub = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let run_bare_cargo = |env_text: &str, target_name: &str| {
        let _ = std::fs::remove_file(&wrapper_log);
        let mut cmd = std::process::Command::new(env!("CARGO"));
        cmd.current_dir(&crate_dir)
            .args(["check", "--locked", "--offline"])
            .env("PATH", &path_with_stub)
            .env("CARGO_TARGET_DIR", temp.path().join(target_name))
            .env("WRAPPER_LOG", &wrapper_log)
            .env_remove("RUSTC_WRAPPER")
            .env_remove("RUSTC_WORKSPACE_WRAPPER")
            .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
            .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER");
        for line in env_text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                cmd.env(k, v);
            }
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "bare cargo check failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::read_to_string(&wrapper_log).unwrap_or_default()
    };

    // R2 start script: exports `RUSTC_WRAPPER=sccache` and bare cargo uses it.
    let r2_env_file = temp.path().join("r2.env");
    std::fs::write(&r2_env_file, "").unwrap();
    let r2_out = std::process::Command::new(root.join("scripts/ci/compiler-cache-start.sh"))
        .env_clear()
        .env("PATH", &path_with_stub)
        .env("GITHUB_ENV", &r2_env_file)
        .env("SCCACHE_BUCKET", "carrick-sccache")
        .env("SCCACHE_S3_RW_MODE", "READ_ONLY")
        .env("CARRICK_SCCACHE_RETRY_SECONDS", "0")
        .output()
        .unwrap();
    assert!(
        r2_out.status.success(),
        "{}",
        String::from_utf8_lossy(&r2_out.stderr)
    );
    let r2_env = std::fs::read_to_string(&r2_env_file).unwrap();
    assert_eq!(r2_env, "RUSTC_WRAPPER=sccache\n");
    let r2_trace = run_bare_cargo(&r2_env, "target-r2");
    assert!(
        !r2_trace.is_empty(),
        "bare cargo did not invoke sccache after compiler-cache-start.sh"
    );

    // Negative witness (R2 transient fallback): no RUSTC_WRAPPER exported and
    // bare cargo compiles uncached without calling sccache.
    let r2_fail_env_file = temp.path().join("r2-fail.env");
    std::fs::write(&r2_fail_env_file, "").unwrap();
    let r2_fail_out = std::process::Command::new(root.join("scripts/ci/compiler-cache-start.sh"))
        .env_clear()
        .env("PATH", &path_with_stub)
        .env("GITHUB_ENV", &r2_fail_env_file)
        .env("SCCACHE_BUCKET", "carrick-sccache")
        .env("SCCACHE_S3_RW_MODE", "READ_ONLY")
        .env("CARRICK_SCCACHE_RETRY_SECONDS", "0")
        .env("STUB_FAIL", "1")
        .output()
        .unwrap();
    assert!(
        r2_fail_out.status.success(),
        "{}",
        String::from_utf8_lossy(&r2_fail_out.stderr)
    );
    let r2_fail_env = std::fs::read_to_string(&r2_fail_env_file).unwrap();
    assert_eq!(r2_fail_env, "CARRICK_SCCACHE=0\n");
    let r2_fail_trace = run_bare_cargo(&r2_fail_env, "target-r2-fallback");
    assert!(
        r2_fail_trace.is_empty(),
        "bare cargo invoked sccache after R2 fallback: {r2_fail_trace}"
    );

    // Local start script: clears hostile ambient RUSTC_WRAPPER for bootstrap,
    // starts the server, exports `RUSTC_WRAPPER=sccache`, and bare cargo uses it.
    let local_env_file = temp.path().join("local.env");
    std::fs::write(&local_env_file, "").unwrap();
    let local_socket = temp.path().join("local.sock");
    let local_out =
        std::process::Command::new(root.join("scripts/ci/compiler-cache-start-local.sh"))
            .env("PATH", &path_with_stub)
            .env("GITHUB_ENV", &local_env_file)
            .env("SCCACHE_SERVER_UDS", &local_socket)
            .env("CARRICK_XTASK_BIN", env!("CARGO_BIN_EXE_carrick-xtask"))
            .env("RUSTC_WRAPPER", "/nonexistent/hostile-bootstrap-wrapper")
            .env_remove("CARRICK_SCCACHE_BIN")
            .output()
            .unwrap();
    assert!(
        local_out.status.success(),
        "{}",
        String::from_utf8_lossy(&local_out.stderr)
    );
    let local_env = std::fs::read_to_string(&local_env_file).unwrap();
    assert_eq!(local_env, "RUSTC_WRAPPER=sccache\n");
    let local_trace = run_bare_cargo(&local_env, "target-local");
    assert!(
        !local_trace.is_empty(),
        "bare cargo did not invoke sccache after compiler-cache-start-local.sh"
    );

    // Negative witnesses (local start): startup failure, missing binary, and
    // missing GITHUB_ENV all exit non-zero without writing RUSTC_WRAPPER.
    let local_fail_env_file = temp.path().join("local-fail.env");
    std::fs::write(&local_fail_env_file, "").unwrap();
    let local_fail_out =
        std::process::Command::new(root.join("scripts/ci/compiler-cache-start-local.sh"))
            .env("PATH", &path_with_stub)
            .env("GITHUB_ENV", &local_fail_env_file)
            .env("SCCACHE_SERVER_UDS", temp.path().join("local-fail.sock"))
            .env("CARRICK_XTASK_BIN", env!("CARGO_BIN_EXE_carrick-xtask"))
            .env("STUB_FAIL", "1")
            .env_remove("CARRICK_SCCACHE_BIN")
            .output()
            .unwrap();
    assert!(
        !local_fail_out.status.success(),
        "local start must fail when sccache --start-server fails"
    );
    assert!(
        std::fs::read_to_string(&local_fail_env_file)
            .unwrap()
            .is_empty(),
        "failed local start must not write to GITHUB_ENV"
    );

    let local_missing_bin_env = temp.path().join("local-missing-bin.env");
    std::fs::write(&local_missing_bin_env, "").unwrap();
    let local_missing_bin =
        std::process::Command::new(root.join("scripts/ci/compiler-cache-start-local.sh"))
            .env("GITHUB_ENV", &local_missing_bin_env)
            .env("SCCACHE_SERVER_UDS", temp.path().join("local-missing.sock"))
            .env("CARRICK_SCCACHE_BIN", temp.path().join("absent-sccache"))
            .env("CARRICK_XTASK_BIN", env!("CARGO_BIN_EXE_carrick-xtask"))
            .output()
            .unwrap();
    assert!(!local_missing_bin.status.success());
    assert!(
        std::fs::read_to_string(&local_missing_bin_env)
            .unwrap()
            .is_empty()
    );

    let local_missing_env =
        std::process::Command::new(root.join("scripts/ci/compiler-cache-start-local.sh"))
            .env("PATH", &path_with_stub)
            .env("SCCACHE_SERVER_UDS", temp.path().join("local-no-env.sock"))
            .env("CARRICK_XTASK_BIN", env!("CARGO_BIN_EXE_carrick-xtask"))
            .env_remove("GITHUB_ENV")
            .env_remove("CARRICK_SCCACHE_BIN")
            .output()
            .unwrap();
    assert!(
        !local_missing_env.status.success(),
        "local start must refuse missing GITHUB_ENV"
    );
}

/// #3716: exporting `RUSTC_WRAPPER=sccache` from `compiler-cache-start*.sh`
/// puts `RUSTC_WRAPPER` into every step of `lint-domains`, `lint-gates`,
/// `linux-unit-*`, and `macos-unit-*`. `_lint-domains-source` unsets
/// `RUSTC_WRAPPER` around `fixtures leaf-closure`, and `test-batch` clears
/// `RUSTC_WRAPPER` only when executing `carrick-xtask` test binaries (keeping
/// it active during compilation) so fixture policy and signed-fixture input
/// `fixtures/environment.rs` stay untouched and `fixtures-publish`/`restore`
/// still reject ambient wrappers.
#[test]
fn ci_gate_recipes_isolate_fixture_policy_from_exported_rustc_wrapper() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let justfile = std::fs::read_to_string(root.join("justfile")).unwrap();
    let recipe_body = |header: &str| {
        justfile
            .split(header)
            .nth(1)
            .unwrap_or_else(|| panic!("missing justfile recipe `{header}`"))
            .split("\n\n")
            .next()
            .unwrap()
    };

    let lint_domains_body = recipe_body("_lint-domains-source:");
    assert!(
        lint_domains_body
            .lines()
            .any(|l| l.trim() == "env -u RUSTC_WRAPPER {{_xtask}} fixtures leaf-closure"),
        "_lint-domains-source must unset RUSTC_WRAPPER for fixtures leaf-closure:\n{lint_domains_body}"
    );

    // Every unit shard and xtask recipe that executes carrick-xtask lib/bin
    // tests must go through `test-batch`, which strips ambient RUSTC_WRAPPER
    // only for xtask test binaries while keeping it active during compilation.
    for (header, expected_batch) in [
        ("test *ARGS: _test-stdio", "test-batch _test-unit-workspace"),
        (
            "test-shard-a *ARGS: _test-stdio",
            "test-batch _test-unit-lanes",
        ),
        (
            "test-shard-b *ARGS: _test-stdio",
            "test-batch _test-unit-workspace",
        ),
        (
            "test-xtask *ARGS:",
            "test-batch {{_xtask_test_artifacts}} _test-xtask",
        ),
    ] {
        let body = recipe_body(header);
        assert!(
            body.contains(expected_batch),
            "{header} must execute through `{expected_batch}` so xtask tests stay isolated:\n{body}"
        );
    }

    // Negative witness: fixture publish/restore/verify entrypoints must never
    // strip ambient RUSTC_WRAPPER.
    for header in [
        "fixtures-publish SHA:",
        "fixtures-restore BUNDLE:",
        "fixtures-verify BUNDLE:",
    ] {
        let body = recipe_body(header);
        assert!(
            !body.contains("RUSTC_WRAPPER"),
            "{header} must preserve ambient RUSTC_WRAPPER rejection:\n{body}"
        );
    }

    // Production-entry witness: with ambient RUSTC_WRAPPER=sccache, bare
    // `fixtures leaf-closure` refuses (policy intact), while `env -u RUSTC_WRAPPER`
    // (as `_lint-domains-source` runs it) succeeds.
    let xtask = env!("CARGO_BIN_EXE_carrick-xtask");
    let refused = std::process::Command::new(xtask)
        .current_dir(&root)
        .args(["fixtures", "leaf-closure"])
        .env("RUSTC_WRAPPER", "sccache")
        .output()
        .unwrap();
    assert!(
        !refused.status.success(),
        "production fixtures leaf-closure must still refuse ambient RUSTC_WRAPPER"
    );
    let refused_stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        refused_stderr.contains("forbids ambient RUSTC_WRAPPER"),
        "{refused_stderr}"
    );

    let allowed = std::process::Command::new("env")
        .current_dir(&root)
        .args(["-u", "RUSTC_WRAPPER", xtask, "fixtures", "leaf-closure"])
        .env("RUSTC_WRAPPER", "sccache")
        .output()
        .unwrap();
    assert!(
        allowed.status.success(),
        "env -u RUSTC_WRAPPER fixtures leaf-closure failed: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
}

/// #4173: `soft-aarch64-native` must finish inside its existing 20-minute
/// limit (never raising `timeout-minutes`) by unifying its debug, standalone
/// EL1-image, and release compiles into one `--release` build with
/// `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true`, reusing both the compiled
/// test binaries and the production `carrick-el1` ELF across the unit and
/// ignored probe steps.
#[test]
fn soft_aarch64_native_unifies_single_release_build_within_existing_timeout() {
    let workflow = load_ci_workflow_for_cache_warm();
    let job = &workflow["jobs"]["soft-aarch64-native"];
    assert_eq!(
        job["timeout-minutes"].as_i64(),
        Some(20),
        "soft-aarch64-native must keep its existing 20-minute budget (raising timeout is a P0)"
    );
    assert_eq!(
        job["env"]["CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS"].as_str(),
        Some("true"),
        "soft-aarch64-native must enable debug assertions on its unified release build"
    );

    let steps = job["steps"].as_vec().unwrap();
    let build_step = steps
        .iter()
        .find(|s| {
            s["run"]
                .as_str()
                .is_some_and(|r| r.contains("--no-run") && r.contains("json-render-diagnostics"))
        })
        .expect("soft-aarch64-native must have a single unified --release --no-run build step");
    let build_run = build_step["run"].as_str().unwrap();
    assert!(
        build_run.contains("cargo test --locked --offline --release --no-run"),
        "build step must compile locked offline release tests:\n{build_run}"
    );
    for pkg in [
        "-p carrick-softcpu-aarch64",
        "-p carrick-host-jit",
        "-p carrick-softcpu-aarch64-host",
    ] {
        assert!(
            build_run.contains(pkg),
            "build step missing `{pkg}`:\n{build_run}"
        );
    }
    assert!(
        build_run.contains("CARRICK_A64_ELF="),
        "build step must export CARRICK_A64_ELF from carrick-el1-image out_dir:\n{build_run}"
    );

    let unit_step = steps
        .iter()
        .find(|s| s["name"].as_str() == Some("Soft aarch64 unit and native execution witnesses"))
        .expect("missing unit witness step");
    assert_eq!(
        unit_step["timeout-minutes"].as_i64(),
        Some(5),
        "unit test step must stay separately time-bounded (5m)"
    );
    let unit_run = unit_step["run"].as_str().unwrap();
    assert!(
        unit_run.contains("cargo test --locked --offline --release")
            && unit_run.contains("-p carrick-softcpu-aarch64")
            && unit_run.contains("-p carrick-host-jit")
            && unit_run.contains("-p carrick-softcpu-aarch64-host")
            && !unit_run.contains("--no-run"),
        "unit step must execute the unified release test suite without recompiling:\n{unit_run}"
    );

    let probe_step = steps
        .iter()
        .find(|s| s["name"].as_str() == Some("Production EL1 image boot probe"))
        .expect("missing production EL1 boot probe step");
    assert_eq!(
        probe_step["timeout-minutes"].as_i64(),
        Some(5),
        "probe test step must stay separately time-bounded (5m)"
    );
    let probe_run = probe_step["run"].as_str().unwrap();
    assert!(
        probe_run.contains("cargo test --locked --offline --release")
            && probe_run.contains("-p carrick-softcpu-aarch64")
            && probe_run.contains("-p carrick-host-jit")
            && probe_run.contains("-p carrick-softcpu-aarch64-host")
            && probe_run.contains("--tests")
            && probe_run.contains("--ignored"),
        "probe step must execute ignored tests using the identical release package union:\n{probe_run}"
    );
    assert!(
        !probe_run.contains("cargo build -p carrick-el1-image"),
        "probe step must reuse CARRICK_A64_ELF instead of triggering a second carrick-el1-image build:\n{probe_run}"
    );

    // No step in soft-aarch64-native may invoke a debug cargo test or standalone
    // carrick-el1-image build.
    for step in steps {
        let Some(run) = step["run"].as_str() else {
            continue;
        };
        assert!(
            !run.contains("cargo build -p carrick-el1-image"),
            "unexpected standalone carrick-el1-image build in step {:?}:\n{run}",
            step["name"]
        );
        for line in run.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("cargo test ") {
                assert!(
                    trimmed.contains("--release"),
                    "soft-aarch64-native must not run a second debug cargo test:\n{trimmed}"
                );
            }
        }
    }

    // Exercise the actual Python ELF-discovery script embedded in the build
    // step against positive and negative synthetic build.jsonl fixtures.
    let py_start = build_run
        .find("python3 -c '")
        .expect("build step must locate CARRICK_A64_ELF via python3 -c '...'")
        + "python3 -c '".len();
    let py_end = build_run[py_start..]
        .find("\n' ")
        .map(|off| py_start + off)
        .expect("unterminated python3 -c block in build step");
    let py_code = &build_run[py_start..py_end];

    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("el1-out");
    let elf_path = out_dir.join("el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1");
    std::fs::create_dir_all(elf_path.parent().unwrap()).unwrap();
    std::fs::write(&elf_path, b"\x7fELF").unwrap();

    let run_locator = |jsonl: &str| {
        let file = tmp.path().join("build.jsonl");
        std::fs::write(&file, jsonl).unwrap();
        std::process::Command::new("python3")
            .args(["-c", py_code, file.to_str().unwrap()])
            .output()
            .unwrap()
    };

    let valid_line = format!(
        "{{\"reason\":\"build-script-executed\",\"package_id\":\"path+file:///repo/crates/carrick-el1-image#0.1.0\",\"out_dir\":\"{}\"}}\n",
        out_dir.display()
    );
    let ok = run_locator(&format!(
        "{{\"reason\":\"compiler-artifact\",\"package_id\":\"other#0.1.0\"}}\n{valid_line}"
    ));
    assert!(
        ok.status.success(),
        "ELF locator failed on valid build.jsonl: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ok.stdout).trim(),
        elf_path.to_str().unwrap()
    );

    // Negative: 0 matching entries must fail closed.
    let none = run_locator("{\"reason\":\"compiler-artifact\",\"package_id\":\"other#0.1.0\"}\n");
    assert!(
        !none.status.success(),
        "ELF locator must fail when carrick-el1-image build-script-executed is missing"
    );

    // Negative: duplicate matching entries must fail closed.
    let dup = run_locator(&format!("{valid_line}{valid_line}"));
    assert!(
        !dup.status.success(),
        "ELF locator must fail when duplicate carrick-el1-image entries appear"
    );

    // Negative: missing ELF binary at resolved out_dir must fail closed.
    std::fs::remove_file(&elf_path).unwrap();
    let missing_file = run_locator(&valid_line);
    assert!(
        !missing_file.status.success(),
        "ELF locator must fail when carrick-el1 ELF file does not exist"
    );
}

const GHCR_MIRROR_PATCH_PATH: &str = "docs/ci/patches/4176-ghcr-mirrors.patch";
const GHCR_MIRROR_MANIFEST_PATH: &str = "docs/ci/mirror-images.toml";

fn load_workflow_with_optional_patch(
    root: &std::path::Path,
    workflow_rel: &str,
    patch_rel: &str,
) -> String {
    let patch = root.join(patch_rel);
    if patch.exists() && !patch_already_applied(root, &patch) {
        let temp = tempfile::tempdir().unwrap();
        let init = std::process::Command::new("git")
            .current_dir(temp.path())
            .args(["init", "-q"])
            .output()
            .unwrap();
        assert!(init.status.success(), "git init failed in tempdir");
        let dst = temp.path().join(workflow_rel);
        std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
        std::fs::copy(root.join(workflow_rel), &dst).unwrap();
        let applied = std::process::Command::new("git")
            .current_dir(temp.path())
            .args(["apply", patch.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            applied.status.success(),
            "git apply {patch_rel} failed: {}",
            String::from_utf8_lossy(&applied.stderr)
        );
        std::fs::read_to_string(dst).unwrap()
    } else {
        std::fs::read_to_string(root.join(workflow_rel)).unwrap()
    }
}

/// #4176: every hosted CI workflow, fixture fetch script, and language-suite
/// Dockerfile must reference only digest-pinned `ghcr.io/carrick-sh/ci-mirror/*`
/// images declared in `docs/ci/mirror-images.toml` — zero Docker Hub pulls and
/// zero unpinned tags.
#[test]
fn hosted_ci_images_are_pinned_to_ghcr_ci_mirror_manifest() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifest_path = root.join(GHCR_MIRROR_MANIFEST_PATH);
    let manifest_raw = std::fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("missing {}: {e}", manifest_path.display()));
    let parsed: toml::Value = toml::from_str(&manifest_raw).expect("valid TOML manifest");
    let images = parsed
        .get("images")
        .and_then(toml::Value::as_array)
        .expect("mirror-images.toml must define [[images]] array");
    assert!(
        images.len() >= 6,
        "mirror-images.toml must declare all 6 pinned CI mirror entries, got {}",
        images.len()
    );

    let mut manifest_digests = std::collections::BTreeMap::<String, String>::new();
    let mut mirror_repos = std::collections::BTreeSet::<String>::new();
    for entry in images {
        let name = entry["name"].as_str().expect("image.name");
        let mirror_repo = entry["mirror_repo"].as_str().expect("image.mirror_repo");
        let digest = entry["digest"].as_str().expect("image.digest");
        let upstream_registry = entry["upstream_registry"]
            .as_str()
            .expect("image.upstream_registry");
        assert_eq!(
            upstream_registry, "registry-1.docker.io",
            "{name}: upstream_registry must be registry-1.docker.io, got {upstream_registry}"
        );
        let _upstream_repo = entry["upstream_repo"]
            .as_str()
            .expect("image.upstream_repo");
        let _upstream_tag = entry["upstream_tag"].as_str().expect("image.upstream_tag");
        let _mirror_tag = entry["mirror_tag"].as_str().expect("image.mirror_tag");
        let _media_type = entry["media_type"].as_str().expect("image.media_type");
        assert!(
            mirror_repo.starts_with("ghcr.io/carrick-sh/ci-mirror/"),
            "{name}: mirror_repo must live under ghcr.io/carrick-sh/ci-mirror/: {mirror_repo}"
        );
        let hex = digest
            .strip_prefix("sha256:")
            .unwrap_or_else(|| panic!("{name}: digest must start with sha256:, got {digest}"));
        assert!(
            hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{name}: invalid sha256 digest {digest}"
        );
        mirror_repos.insert(mirror_repo.to_owned());
        let prev = manifest_digests.insert(digest.to_owned(), mirror_repo.to_owned());
        assert!(prev.is_none(), "duplicate digest in manifest: {digest}");
    }
    for required_repo in [
        "ghcr.io/carrick-sh/ci-mirror/registry",
        "ghcr.io/carrick-sh/ci-mirror/python",
        "ghcr.io/carrick-sh/ci-mirror/golang",
        "ghcr.io/carrick-sh/ci-mirror/debian",
    ] {
        assert!(
            mirror_repos.contains(required_repo),
            "mirror-images.toml missing required mirror repo {required_repo}"
        );
    }

    let soft_suites_yml = load_workflow_with_optional_patch(
        &root,
        ".github/workflows/soft-a64-suites.yml",
        GHCR_MIRROR_PATCH_PATH,
    );
    let ci_yml = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let dispatch_yml =
        std::fs::read_to_string(root.join(".github/workflows/soft-a64-dispatch.yml")).unwrap();
    let fetch_py = std::fs::read_to_string(root.join("scripts/ci/fetch-arm64-python.sh")).unwrap();
    let cpython_df = std::fs::read_to_string(root.join("docker/cpython-test/Dockerfile")).unwrap();
    let go_df = std::fs::read_to_string(root.join("docker/go-conformance/Dockerfile")).unwrap();
    let node_df =
        std::fs::read_to_string(root.join("docker/nodejs-conformance/Dockerfile")).unwrap();
    let suites_rs =
        std::fs::read_to_string(root.join("crates/carrick-xtask/src/soft_a64_suites.rs")).unwrap();

    // No hosted workflow, fetch script, or language-suite Dockerfile may pull
    // from Docker Hub or use unpinned upstream tags.
    for (label, content) in [
        (".github/workflows/soft-a64-suites.yml", &soft_suites_yml),
        (".github/workflows/ci.yml", &ci_yml),
        (".github/workflows/soft-a64-dispatch.yml", &dispatch_yml),
        ("scripts/ci/fetch-arm64-python.sh", &fetch_py),
        ("docker/cpython-test/Dockerfile", &cpython_df),
        ("docker/go-conformance/Dockerfile", &go_df),
        ("docker/nodejs-conformance/Dockerfile", &node_df),
    ] {
        for forbidden in [
            "docker.io",
            "auth.docker.io",
            "registry-1.docker.io",
            " registry:2",
            "FROM python:",
            "FROM golang:",
            "FROM debian:",
        ] {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') {
                    continue;
                }
                assert!(
                    !line.contains(forbidden),
                    "{label} must not reference `{forbidden}` (use ghcr.io/carrick-sh/ci-mirror/* pinned by manifest digest):\n  {line}"
                );
            }
        }
    }

    // Every `FROM` instruction in the three language-suite Dockerfiles must use
    // `ghcr.io/carrick-sh/ci-mirror/...` pinned by `@sha256:...` (or the
    // digest-pinned `CPYTHON_BASE_IMAGE@CPYTHON_BASE_DIGEST` args).
    assert!(
        cpython_df.contains("ARG CPYTHON_BASE_IMAGE=ghcr.io/carrick-sh/ci-mirror/python"),
        "docker/cpython-test/Dockerfile must default CPYTHON_BASE_IMAGE to ghcr.io/carrick-sh/ci-mirror/python"
    );
    assert!(
        cpython_df.contains("FROM ${CPYTHON_BASE_IMAGE}@${CPYTHON_BASE_DIGEST}"),
        "docker/cpython-test/Dockerfile must pin FROM by CPYTHON_BASE_IMAGE@CPYTHON_BASE_DIGEST"
    );
    for (label, df, repo) in [
        (
            "docker/go-conformance/Dockerfile",
            &go_df,
            "ghcr.io/carrick-sh/ci-mirror/golang@sha256:",
        ),
        (
            "docker/nodejs-conformance/Dockerfile",
            &node_df,
            "ghcr.io/carrick-sh/ci-mirror/debian@sha256:",
        ),
    ] {
        assert!(
            df.lines()
                .any(|l| l.trim().starts_with("FROM ") && l.contains(repo)),
            "{label} must pull FROM {repo}<digest>"
        );
    }
    assert!(
        soft_suites_yml.contains("ghcr.io/carrick-sh/ci-mirror/registry@sha256:"),
        "soft-a64-suites.yml must run local registry from ghcr.io/carrick-sh/ci-mirror/registry@sha256:<digest>"
    );

    // Every pinned mirror digest referenced across workflows, fetch script,
    // Dockerfiles, and xtask build-arg overrides must appear in
    // docs/ci/mirror-images.toml with its matching mirror_repo, and every
    // manifest entry must be referenced by at least one consumer.
    let mirror_ref_re =
        regex::Regex::new(r"(ghcr\.io/carrick-sh/ci-mirror/[a-z0-9_-]+)@(sha256:[0-9a-f]{64})")
            .unwrap();
    let digest_arg_re = regex::Regex::new(r"CPYTHON_BASE_DIGEST=(sha256:[0-9a-f]{64})").unwrap();
    let fetch_sha_re = regex::Regex::new(r"manifest_sha256=([0-9a-f]{64})").unwrap();
    let mut seen_digests = std::collections::BTreeSet::<String>::new();

    for (label, content) in [
        (".github/workflows/soft-a64-suites.yml", &soft_suites_yml),
        ("docker/go-conformance/Dockerfile", &go_df),
        ("docker/nodejs-conformance/Dockerfile", &node_df),
    ] {
        for cap in mirror_ref_re.captures_iter(content) {
            let repo = &cap[1];
            let digest = &cap[2];
            let expected_repo = manifest_digests.get(digest).unwrap_or_else(|| {
                panic!(
                    "{label} references digest {digest} not declared in {GHCR_MIRROR_MANIFEST_PATH}"
                )
            });
            assert_eq!(
                expected_repo, repo,
                "{label}: digest {digest} belongs to {expected_repo}, not {repo}"
            );
            seen_digests.insert(digest.to_owned());
        }
    }
    for (label, content) in [
        ("docker/cpython-test/Dockerfile", &cpython_df),
        ("crates/carrick-xtask/src/soft_a64_suites.rs", &suites_rs),
    ] {
        for cap in digest_arg_re.captures_iter(content) {
            let digest = &cap[1];
            let expected_repo = manifest_digests.get(digest).unwrap_or_else(|| {
                panic!("{label} references CPYTHON_BASE_DIGEST {digest} not declared in {GHCR_MIRROR_MANIFEST_PATH}")
            });
            assert_eq!(
                expected_repo, "ghcr.io/carrick-sh/ci-mirror/python",
                "{label}: digest {digest} belongs to {expected_repo}"
            );
            seen_digests.insert(digest.to_owned());
        }
    }
    for cap in fetch_sha_re.captures_iter(&fetch_py) {
        let digest = format!("sha256:{}", &cap[1]);
        let expected_repo = manifest_digests.get(&digest).unwrap_or_else(|| {
            panic!(
                "fetch-arm64-python.sh digest {digest} not declared in {GHCR_MIRROR_MANIFEST_PATH}"
            )
        });
        assert_eq!(expected_repo, "ghcr.io/carrick-sh/ci-mirror/python");
        seen_digests.insert(digest);
    }

    for digest in manifest_digests.keys() {
        assert!(
            seen_digests.contains(digest),
            "mirror-images.toml entry {digest} is unused by any workflow/Dockerfile/fetch script"
        );
    }
}

/// #4176: `scripts/ci/fetch-arm64-python.sh` completes end-to-end with Docker
/// Hub completely unreachable (stubs fail closed on any `docker.io` contact),
/// verifying real `sha256sum --check --strict` on the exact GHCR manifest bytes
/// and refusing tampered manifests before any `docker pull`.
#[test]
fn fetch_arm64_python_pulls_only_from_ghcr_mirror_with_docker_hub_unreachable() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("scripts/ci/fetch-arm64-python.sh");
    let manifest_fixture =
        root.join("crates/carrick-xtask/tests/fixtures/arm64-python-manifest.json");
    let expected_sha = "c61cffc3bacb94ed026ff8b45d5114b7693dd0420baca0a1ace0e3d0ce9035fd";

    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let curl_log = tmp.path().join("curl.log");
    let docker_log = tmp.path().join("docker.log");

    // Prepare a real tar stream containing a marker file so `docker export | tar`
    // exercises the production pipeline end-to-end.
    let tar_src = tmp.path().join("rootfs-src");
    std::fs::create_dir_all(&tar_src).unwrap();
    std::fs::write(tar_src.join("hello.txt"), b"ok\n").unwrap();
    let sample_tar = tmp.path().join("sample.tar");
    let tar_status = std::process::Command::new("tar")
        .args([
            "-cf",
            sample_tar.to_str().unwrap(),
            "-C",
            tar_src.to_str().unwrap(),
            ".",
        ])
        .status()
        .unwrap();
    assert!(tar_status.success());

    carrick_test_support::executable::write_executable(
        bin.join("curl"),
        format!(
            "#!/usr/bin/env bash\n\
             set -euo pipefail\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             for a in \"$@\"; do\n\
               case \"$a\" in *docker.io*) echo \"FORBIDDEN DOCKER HUB CONTACT: $a\" >&2; exit 99 ;; esac\n\
             done\n\
             out=\"\"\n\
             url=\"\"\n\
             while (( $# > 0 )); do\n\
               case \"$1\" in\n\
                 --output|-o) out=\"$2\"; shift 2 ;;\n\
                 --header|-H) shift 2 ;;\n\
                 http://*|https://*) url=\"$1\"; shift ;;\n\
                 *) shift ;;\n\
               esac\n\
             done\n\
             case \"$url\" in\n\
               \"https://ghcr.io/token?service=ghcr.io&scope=repository:carrick-sh/ci-mirror/python:pull\")\n\
                 printf '{{\"token\":\"ghcr-anon-token\"}}\\n'\n\
                 ;;\n\
               \"https://ghcr.io/v2/carrick-sh/ci-mirror/python/manifests/sha256:{expected_sha}\")\n\
                 if [ \"${{TAMPER_MANIFEST:-0}}\" = \"1\" ]; then\n\
                   printf '{{\"tampered\":true}}\\n' > \"$out\"\n\
                 else\n\
                   cp '{}' \"$out\"\n\
                 fi\n\
                 ;;\n\
               *)\n\
                 echo \"UNEXPECTED URL: $url\" >&2; exit 98\n\
                 ;;\n\
             esac\n",
            curl_log.display(),
            manifest_fixture.display()
        ),
    );
    carrick_test_support::executable::write_executable(
        bin.join("docker"),
        format!(
            "#!/usr/bin/env bash\n\
             set -euo pipefail\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             for a in \"$@\"; do\n\
               case \"$a\" in *docker.io*) echo \"FORBIDDEN DOCKER HUB PULL: $a\" >&2; exit 99 ;; esac\n\
             done\n\
             case \"$1\" in\n\
               pull) exit 0 ;;\n\
               create) echo \"cid-test-123\" ;;\n\
               export) cat '{}' ;;\n\
               rm) exit 0 ;;\n\
               *) echo \"unexpected docker subcmd: $*\" >&2; exit 97 ;;\n\
             esac\n",
            docker_log.display(),
            sample_tar.display()
        ),
    );

    let path_env = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());

    // Positive: completes cleanly with zero Docker Hub contact.
    let out_root = tmp.path().join("py-root");
    let ok = std::process::Command::new(&script)
        .arg(&out_root)
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "fetch-arm64-python.sh failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(
        std::fs::read(out_root.join(".carrick-image-manifest.json")).unwrap(),
        std::fs::read(&manifest_fixture).unwrap(),
        "installed manifest bytes must match pinned digest exactly"
    );
    assert!(out_root.join("hello.txt").is_file());
    let docker_calls = std::fs::read_to_string(&docker_log).unwrap();
    assert!(
        docker_calls.contains(&format!(
            "pull --platform linux/arm64 ghcr.io/carrick-sh/ci-mirror/python@sha256:{expected_sha}"
        )),
        "expected GHCR digest pull, got:\n{docker_calls}"
    );

    // Negative: tampered manifest bytes must fail sha256sum before any docker pull.
    let _ = std::fs::remove_file(&docker_log);
    let bad_root = tmp.path().join("py-root-bad");
    let bad = std::process::Command::new(&script)
        .arg(&bad_root)
        .env("PATH", &path_env)
        .env("TAMPER_MANIFEST", "1")
        .output()
        .unwrap();
    assert!(
        !bad.status.success(),
        "tampered manifest must fail sha256sum check"
    );
    assert!(
        !docker_log.exists(),
        "tampered manifest must abort before invoking docker"
    );
    assert!(
        !bad_root.join(".carrick-image-manifest.json").exists(),
        "tampered manifest must not be installed"
    );
}

/// #4176: `scripts/ci/mirror-ghcr-images.py` copies single-arch OCI manifests
/// and multi-arch OCI indexes preserving exact byte-for-byte digests, is
/// strictly idempotent on re-run (0 upload requests), and fails closed on
/// upstream digest mismatch, mirror header mismatch, and mirror GET body
/// digest mismatch (even when mirror Digest headers match).
#[test]
fn mirror_ghcr_images_script_is_idempotent_and_verifies_exact_digests() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("scripts/ci/mirror-ghcr-images.py");
    assert!(
        script.is_file(),
        "missing mirror script: {}",
        script.display()
    );
    let harness = r#"
import contextlib, hashlib, http.server, importlib.util, io, json, os, sys, tempfile, threading, urllib.parse, urllib.request

script = sys.argv[1]
spec = importlib.util.spec_from_file_location("mirror_ghcr_images", script)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class RegistryState:
    def __init__(
        self,
        tamper_manifest_digest=False,
        tamper_verify_head_header=False,
        tamper_verify_get_header=False,
        tamper_verify_body=False,
    ):
        self.blobs = {}       # (repo, digest) -> bytes
        self.manifests = {}   # (repo, ref) -> (content_type, bytes)
        self.uploads = {}     # upload_id -> (repo, bytearray)
        self.puts = 0
        self.posts = 0
        self.tamper_manifest_digest = tamper_manifest_digest
        self.tamper_verify_head_header = tamper_verify_head_header
        self.tamper_verify_get_header = tamper_verify_get_header
        self.tamper_verify_body = tamper_verify_body

def make_handler(state):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_HEAD(self):
            parts = self.path.split("?", 1)[0].strip("/").split("/")
            # /v2/<repo...>/manifests/<ref> or /v2/<repo...>/blobs/<digest>
            if len(parts) >= 4 and parts[0] == "v2":
                kind = parts[-2]
                ref = parts[-1]
                repo = "/".join(parts[1:-2])
                if kind == "blobs" and (repo, ref) in state.blobs:
                    self.send_response(200)
                    self.send_header("Docker-Content-Digest", ref)
                    self.send_header("Content-Length", str(len(state.blobs[(repo, ref)])))
                    self.end_headers()
                    return
                if kind == "manifests" and (repo, ref) in state.manifests:
                    ct, raw = state.manifests[(repo, ref)]
                    dig = "sha256:" + hashlib.sha256(raw).hexdigest()
                    if state.tamper_verify_head_header:
                        dig = "sha256:" + ("0" * 64)
                    self.send_response(200)
                    self.send_header("Content-Type", ct)
                    self.send_header("Docker-Content-Digest", dig)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    return
            self.send_response(404)
            self.end_headers()

        def do_GET(self):
            parts = self.path.split("?", 1)[0].strip("/").split("/")
            if len(parts) >= 4 and parts[0] == "v2":
                kind = parts[-2]
                ref = parts[-1]
                repo = "/".join(parts[1:-2])
                if kind == "blobs" and (repo, ref) in state.blobs:
                    raw = state.blobs[(repo, ref)]
                    self.send_response(200)
                    self.send_header("Docker-Content-Digest", ref)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if kind == "manifests" and (repo, ref) in state.manifests:
                    ct, raw = state.manifests[(repo, ref)]
                    # Authentic digest header from stored manifest before any body tamper.
                    expected_dig = "sha256:" + hashlib.sha256(raw).hexdigest()
                    body = raw
                    if state.tamper_manifest_digest:
                        body = raw + b" "
                        dig = "sha256:" + hashlib.sha256(body).hexdigest()
                    elif state.tamper_verify_body:
                        # Expected digest header matches, but body bytes are corrupted.
                        body = raw + b" "
                        dig = expected_dig
                    else:
                        dig = expected_dig
                    if state.tamper_verify_get_header:
                        dig = "sha256:" + ("0" * 64)
                    self.send_response(200)
                    self.send_header("Content-Type", ct)
                    self.send_header("Docker-Content-Digest", dig)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            state.posts += 1
            parts = self.path.split("?", 1)[0].strip("/").split("/")
            if len(parts) >= 4 and parts[0] == "v2" and parts[-2:] == ["blobs", "uploads"]:
                repo = "/".join(parts[1:-2])
                uid = f"u{state.posts}"
                state.uploads[uid] = (repo, bytearray())
                self.send_response(202)
                self.send_header("Location", f"/v2/{repo}/blobs/uploads/{uid}")
                self.end_headers()
                return
            self.send_response(400)
            self.end_headers()

        def do_PUT(self):
            state.puts += 1
            path_only, _, query = self.path.partition("?")
            parts = path_only.strip("/").split("/")
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            if len(parts) >= 5 and parts[0] == "v2" and parts[-3:-1] == ["blobs", "uploads"]:
                uid = parts[-1]
                repo, buf = state.uploads.pop(uid)
                buf.extend(body)
                params = dict(kv.split("=", 1) for kv in query.split("&") if "=" in kv)
                dig = params["digest"]
                actual = "sha256:" + hashlib.sha256(buf).hexdigest()
                if actual != dig:
                    self.send_response(400)
                    self.end_headers()
                    return
                state.blobs[(repo, dig)] = bytes(buf)
                self.send_response(201)
                self.send_header("Docker-Content-Digest", dig)
                self.end_headers()
                return
            if len(parts) >= 4 and parts[0] == "v2" and parts[-2] == "manifests":
                ref = parts[-1]
                repo = "/".join(parts[1:-2])
                ct = self.headers.get("Content-Type", "application/vnd.oci.image.manifest.v1+json")
                dig = "sha256:" + hashlib.sha256(body).hexdigest()
                state.manifests[(repo, ref)] = (ct, body)
                state.manifests[(repo, dig)] = (ct, body)
                self.send_response(201)
                self.send_header("Docker-Content-Digest", dig)
                self.end_headers()
                return
            self.send_response(400)
            self.end_headers()
    return Handler

def start_server(state):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"127.0.0.1:{srv.server_address[1]}"

def run_main_routed(argv, route_map):
    requests_log = []
    local_http = urllib.request.HTTPHandler()

    class FailClosedHttp(urllib.request.HTTPHandler):
        def http_open(self, req):
            requests_log.append((req.get_method(), req.full_url))
            raise AssertionError(f"FORBIDDEN PLAINTEXT HTTP REQUEST: {req.get_method()} {req.full_url}")

    class RoutedHttps(urllib.request.HTTPSHandler):
        def https_open(self, req):
            url = req.full_url
            requests_log.append((req.get_method(), url))
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme != "https" or parsed.netloc not in route_map:
                raise AssertionError(f"FORBIDDEN NETWORK REQUEST: {req.get_method()} {url}")
            target = route_map[parsed.netloc]
            rewritten_url = urllib.parse.urlunparse(
                ("http", target, parsed.path, parsed.params, parsed.query, "")
            )
            hdrs = {k: v for k, v in req.header_items() if k.lower() != "host"}
            rewritten = urllib.request.Request(
                rewritten_url, data=req.data, headers=hdrs, method=req.get_method()
            )
            rewritten.timeout = getattr(req, "timeout", 30)
            return local_http.http_open(rewritten)

    no_redir = urllib.request.build_opener(mod.NoRedirect, RoutedHttps(), FailClosedHttp())
    default_op = urllib.request.build_opener(RoutedHttps(), FailClosedHttp())

    orig_no_redir = mod._NO_REDIRECT_OPENER
    has_default_op = hasattr(mod, "_DEFAULT_OPENER")
    orig_default_op = getattr(mod, "_DEFAULT_OPENER", None)
    orig_urlopen = urllib.request.urlopen

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    rc = 0
    try:
        mod._NO_REDIRECT_OPENER = no_redir
        if has_default_op:
            mod._DEFAULT_OPENER = default_op
        urllib.request.urlopen = default_op.open
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            try:
                rc = mod.main(argv)
            except SystemExit as exc:
                rc = exc.code if isinstance(exc.code, int) else 1
            except Exception as exc:
                err_buf.write(f"{type(exc).__name__}: {exc}\n")
                rc = 1
    finally:
        mod._NO_REDIRECT_OPENER = orig_no_redir
        if has_default_op:
            mod._DEFAULT_OPENER = orig_default_op
        urllib.request.urlopen = orig_urlopen

    return rc, out_buf.getvalue(), err_buf.getvalue(), requests_log

def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()

upstream = RegistryState()
# Single-arch manifest
cfg1 = b'{"architecture":"arm64","os":"linux"}'
lay1 = b"layer-one-bytes"
m1_raw = json.dumps({
    "schemaVersion": 2,
    "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": sha(cfg1), "size": len(cfg1)},
    "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sha(lay1), "size": len(lay1)}],
}).encode()
m1_dig = sha(m1_raw)
upstream.blobs[("library/python", sha(cfg1))] = cfg1
upstream.blobs[("library/python", sha(lay1))] = lay1
upstream.manifests[("library/python", m1_dig)] = ("application/vnd.oci.image.manifest.v1+json", m1_raw)

# Multi-arch OCI index referencing two child manifests
child_descs = []
for arch in ("amd64", "arm64"):
    c = f'{{"architecture":"{arch}","os":"linux"}}'.encode()
    l = f"layer-{arch}".encode()
    mr = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": sha(c), "size": len(c)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sha(l), "size": len(l)}],
    }).encode()
    upstream.blobs[("library/registry", sha(c))] = c
    upstream.blobs[("library/registry", sha(l))] = l
    upstream.manifests[("library/registry", sha(mr))] = ("application/vnd.oci.image.manifest.v1+json", mr)
    child_descs.append({
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": sha(mr),
        "size": len(mr),
        "platform": {"architecture": arch, "os": "linux"},
    })
idx_raw = json.dumps({
    "schemaVersion": 2,
    "mediaType": "application/vnd.oci.image.index.v1+json",
    "manifests": child_descs,
}).encode()
idx_dig = sha(idx_raw)
upstream.manifests[("library/registry", idx_dig)] = ("application/vnd.oci.image.index.v1+json", idx_raw)

mirror = RegistryState()
up_srv, up_addr = start_server(upstream)
mi_srv, mi_addr = start_server(mirror)
routes = {"registry-1.docker.io": up_addr, "ghcr.io": mi_addr}

with tempfile.TemporaryDirectory() as td:
    manifest_toml = os.path.join(td, "mirror-images.toml")
    with open(manifest_toml, "w") as f:
        f.write(f'''
[[images]]
name = "python_arm64"
upstream_registry = "registry-1.docker.io"
upstream_repo = "library/python"
upstream_tag = "3.12-slim"
mirror_repo = "ghcr.io/carrick-sh/ci-mirror/python"
mirror_tag = "3.12-slim-arm64"
digest = "{m1_dig}"
media_type = "application/vnd.oci.image.manifest.v1+json"

[[images]]
name = "registry_2"
upstream_registry = "registry-1.docker.io"
upstream_repo = "library/registry"
upstream_tag = "2"
mirror_repo = "ghcr.io/carrick-sh/ci-mirror/registry"
mirror_tag = "2"
digest = "{idx_dig}"
media_type = "application/vnd.oci.image.index.v1+json"
''')

    # 1. First run mirrors both single-arch manifest and multi-arch index.
    rc1, out1, err1, reqs1 = run_main_routed(["--manifest", manifest_toml], routes)
    assert rc1 == 0, f"first mirror run failed:\nstdout={out1}\nstderr={err1}"
    assert ("carrick-sh/ci-mirror/python", m1_dig) in mirror.manifests
    assert ("carrick-sh/ci-mirror/registry", idx_dig) in mirror.manifests
    assert ("carrick-sh/ci-mirror/registry", "2") in mirror.manifests
    first_puts, first_posts = mirror.puts, mirror.posts
    assert first_puts > 0 and first_posts > 0
    assert any(u.startswith("https://ghcr.io/v2/carrick-sh/ci-mirror/") for _, u in reqs1)

    # 2. Second run is strictly idempotent: zero new POST/PUT uploads.
    rc2, out2, err2, _ = run_main_routed(["--manifest", manifest_toml], routes)
    assert rc2 == 0, f"idempotent re-run failed:\nstdout={out2}\nstderr={err2}"
    assert mirror.puts == first_puts and mirror.posts == first_posts, (
        f"re-run was not idempotent: puts {first_puts}->{mirror.puts}, posts {first_posts}->{mirror.posts}"
    )

    # 3. --verify-only passes when mirror serves exact headers and exact body bytes.
    rc3v, out3v, err3v, _ = run_main_routed(["--manifest", manifest_toml, "--verify-only"], routes)
    assert rc3v == 0, f"--verify-only failed:\nstdout={out3v}\nstderr={err3v}"
    assert "VERIFIED python_arm64" in out3v and "VERIFIED registry_2" in out3v

    # 4. Negative: tampered upstream manifest bytes refused before any push.
    bad_mirror = RegistryState()
    bad_up = RegistryState(tamper_manifest_digest=True)
    bad_up.blobs.update(upstream.blobs)
    bad_up.manifests.update(upstream.manifests)
    bu_srv, bu_addr = start_server(bad_up)
    bm_srv, bm_addr = start_server(bad_mirror)
    rc4, _, err4, _ = run_main_routed(
        ["--manifest", manifest_toml],
        {"registry-1.docker.io": bu_addr, "ghcr.io": bm_addr},
    )
    assert rc4 != 0, "tampered upstream manifest must be refused"
    assert "upstream manifest bytes" in err4, f"expected upstream body mismatch error, got:\n{err4}"
    assert bad_mirror.puts == 0 and bad_mirror.posts == 0, "must abort before uploading to mirror"
    bu_srv.shutdown()
    bm_srv.shutdown()

    # 5. Negative: mirror returning wrong HEAD Docker-Content-Digest must fail closed.
    bad_head = RegistryState(tamper_verify_head_header=True)
    bh_srv, bh_addr = start_server(bad_head)
    rc5, _, err5, _ = run_main_routed(
        ["--manifest", manifest_toml],
        {"registry-1.docker.io": up_addr, "ghcr.io": bh_addr},
    )
    assert rc5 != 0, "mirror returning mismatched HEAD Docker-Content-Digest must fail closed"
    assert "mirror HEAD digest mismatch" in err5, f"expected mirror HEAD mismatch error, got:\n{err5}"
    bh_srv.shutdown()

    # 6. Negative: mirror returning expected HEAD + GET Docker-Content-Digest headers
    #    but mismatched GET body bytes must fail specifically on body verification
    #    (both on post-push verification and on --verify-only).
    bad_body = RegistryState(tamper_verify_body=True)
    bb_srv, bb_addr = start_server(bad_body)
    rc6a, _, err6a, _ = run_main_routed(
        ["--manifest", manifest_toml],
        {"registry-1.docker.io": up_addr, "ghcr.io": bb_addr},
    )
    assert rc6a != 0, "mirror returning mismatched GET body bytes must fail post-push verification"
    assert "mirror GET body digest mismatch" in err6a, (
        f"expected failure specifically on mirror GET body verification, got:\n{err6a}"
    )
    assert "mirror HEAD digest mismatch" not in err6a and "mirror GET header digest mismatch" not in err6a, (
        f"mirror GET body test must not fail on header mismatch:\n{err6a}"
    )
    rc6b, _, err6b, _ = run_main_routed(
        ["--manifest", manifest_toml, "--verify-only"],
        {"registry-1.docker.io": up_addr, "ghcr.io": bb_addr},
    )
    assert rc6b != 0, "--verify-only with mismatched mirror GET body bytes must fail closed"
    assert "mirror GET body digest mismatch" in err6b, (
        f"expected --verify-only failure specifically on mirror GET body verification, got:\n{err6b}"
    )
    bb_srv.shutdown()

    # 7. Negative: mirror returning matching HEAD digest and matching GET body bytes
    #    but wrong GET Docker-Content-Digest header must fail specifically on GET header check.
    bad_get_hdr = RegistryState(tamper_verify_get_header=True)
    bg_srv, bg_addr = start_server(bad_get_hdr)
    rc7, _, err7, _ = run_main_routed(
        ["--manifest", manifest_toml],
        {"registry-1.docker.io": up_addr, "ghcr.io": bg_addr},
    )
    assert rc7 != 0, "mirror returning mismatched GET Docker-Content-Digest must fail closed"
    assert "mirror GET header digest mismatch" in err7, (
        f"expected failure specifically on mirror GET header verification, got:\n{err7}"
    )
    bg_srv.shutdown()

up_srv.shutdown()
mi_srv.shutdown()
print("MIRROR_HARNESS_OK")
"#;

    let out = std::process::Command::new("python3")
        .args(["-c", harness, script.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "mirror script harness failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("MIRROR_HARNESS_OK"));
}

/// #4176: `scripts/ci/mirror-ghcr-images.py` enforces strict registry and
/// repository boundaries in production: it refuses any destination outside
/// `ghcr.io/carrick-sh/ci-mirror/*`, any upstream other than the manifest's
/// allowed registry (`registry-1.docker.io`), and any CLI base-URL overrides,
/// making zero network requests on every refusal.
#[test]
fn mirror_ghcr_images_script_refuses_disallowed_registries_and_repos_without_network() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("scripts/ci/mirror-ghcr-images.py");
    assert!(
        script.is_file(),
        "missing mirror script: {}",
        script.display()
    );
    let harness = r#"
import contextlib, importlib.util, io, os, subprocess, sys, tempfile, urllib.request

script = sys.argv[1]
spec = importlib.util.spec_from_file_location("mirror_ghcr_images", script)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

VALID_DIGEST = "sha256:" + ("a" * 64)
VALID_DIGEST_2 = "sha256:" + ("b" * 64)

def run_main_no_network(argv):
    requests_made = []

    class BlockHttp(urllib.request.HTTPHandler):
        def http_open(self, req):
            requests_made.append((req.get_method(), req.full_url))
            raise AssertionError(f"UNEXPECTED HTTP REQUEST ON REFUSED INPUT: {req.get_method()} {req.full_url}")

    class BlockHttps(urllib.request.HTTPSHandler):
        def https_open(self, req):
            requests_made.append((req.get_method(), req.full_url))
            raise AssertionError(f"UNEXPECTED HTTPS REQUEST ON REFUSED INPUT: {req.get_method()} {req.full_url}")

    no_redir = urllib.request.build_opener(mod.NoRedirect, BlockHttps(), BlockHttp())
    default_op = urllib.request.build_opener(BlockHttps(), BlockHttp())

    orig_no_redir = mod._NO_REDIRECT_OPENER
    has_default_op = hasattr(mod, "_DEFAULT_OPENER")
    orig_default_op = getattr(mod, "_DEFAULT_OPENER", None)
    orig_urlopen = urllib.request.urlopen

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    rc = 0
    try:
        mod._NO_REDIRECT_OPENER = no_redir
        if has_default_op:
            mod._DEFAULT_OPENER = default_op
        urllib.request.urlopen = default_op.open
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            try:
                rc = mod.main(argv)
            except SystemExit as exc:
                rc = exc.code if isinstance(exc.code, int) else 1
            except Exception as exc:
                err_buf.write(f"{type(exc).__name__}: {exc}\n")
                rc = 1
    finally:
        mod._NO_REDIRECT_OPENER = orig_no_redir
        if has_default_op:
            mod._DEFAULT_OPENER = orig_default_op
        urllib.request.urlopen = orig_urlopen

    return rc, out_buf.getvalue(), err_buf.getvalue(), requests_made

with tempfile.TemporaryDirectory() as td:
    valid_manifest = os.path.join(td, "valid.toml")
    with open(valid_manifest, "w") as f:
        f.write(f'''
[[images]]
name = "python_arm64"
upstream_registry = "registry-1.docker.io"
upstream_repo = "library/python"
upstream_tag = "3.12-slim"
mirror_repo = "ghcr.io/carrick-sh/ci-mirror/python"
mirror_tag = "3.12-slim-arm64"
digest = "{VALID_DIGEST}"
media_type = "application/vnd.oci.image.manifest.v1+json"
''')

    # 1. Production CLI must NOT accept test-double URL override flags (subprocess + in-process).
    for flag in ("--upstream-base-url", "--mirror-base-url"):
        sub = subprocess.run(
            ["python3", script, "--manifest", valid_manifest, flag, "http://127.0.0.1:9"],
            capture_output=True, text=True,
        )
        assert sub.returncode == 2, (
            f"production CLI must reject {flag} with rc=2, got rc={sub.returncode}\n"
            f"stdout={sub.stdout}\nstderr={sub.stderr}"
        )
        rc, _, err, reqs = run_main_no_network(["--manifest", valid_manifest, flag, "http://127.0.0.1:9"])
        assert rc == 2, f"in-process CLI must reject {flag} with rc=2, got rc={rc} stderr={err}"
        assert reqs == [], f"CLI refusal for {flag} must make zero requests, saw {reqs}"

    # 2. Disallowed destinations (anything outside ghcr.io/carrick-sh/ci-mirror/*) must fail with zero requests.
    bad_destinations = [
        ("different_host", "evil.example/carrick-sh/ci-mirror/python"),
        ("docker_hub_host", "docker.io/carrick-sh/ci-mirror/python"),
        ("host_suffix_spoof", "ghcr.io.evil.example/carrick-sh/ci-mirror/python"),
        ("wrong_org", "ghcr.io/other-org/ci-mirror/python"),
        ("wrong_namespace", "ghcr.io/carrick-sh/carrick/python"),
        ("missing_leaf", "ghcr.io/carrick-sh/ci-mirror"),
        ("trailing_slash_only", "ghcr.io/carrick-sh/ci-mirror/"),
        ("path_traversal", "ghcr.io/carrick-sh/ci-mirror/../carrick"),
        ("scheme_prefix", "https://ghcr.io/carrick-sh/ci-mirror/python"),
        ("query_injection", "ghcr.io/carrick-sh/ci-mirror/python?x=1"),
    ]
    for label, mirror_repo in bad_destinations:
        path = os.path.join(td, f"bad-dest-{label}.toml")
        with open(path, "w") as f:
            f.write(f'''
[[images]]
name = "valid_first"
upstream_registry = "registry-1.docker.io"
upstream_repo = "library/python"
upstream_tag = "3.12-slim"
mirror_repo = "ghcr.io/carrick-sh/ci-mirror/python"
mirror_tag = "3.12-slim-arm64"
digest = "{VALID_DIGEST}"
media_type = "application/vnd.oci.image.manifest.v1+json"

[[images]]
name = "bad_second"
upstream_registry = "registry-1.docker.io"
upstream_repo = "library/registry"
upstream_tag = "2"
mirror_repo = "{mirror_repo}"
mirror_tag = "2"
digest = "{VALID_DIGEST_2}"
media_type = "application/vnd.oci.image.index.v1+json"
''')
        for extra in ([], ["--verify-only"], ["--dry-run"]):
            rc, _, err, reqs = run_main_no_network(["--manifest", path, *extra])
            assert rc != 0, (
                f"disallowed destination {label} ({mirror_repo!r}) with {extra} must be refused"
            )
            assert reqs == [], (
                f"disallowed destination {label} ({mirror_repo!r}) with {extra} made network requests: {reqs}"
            )
            assert "ghcr.io/carrick-sh/ci-mirror/" in err, (
                f"disallowed destination {label} error must cite required destination boundary, got:\n{err}"
            )
        sub = subprocess.run(["python3", script, "--manifest", path, "--verify-only"], capture_output=True, text=True)
        assert sub.returncode != 0, f"subprocess must refuse disallowed destination {label}"

    # 3. Disallowed upstream registries (anything other than manifest's registry-1.docker.io) must fail with zero requests.
    bad_upstreams = [
        ("other_host", "evil.example"),
        ("quay_host", "quay.io"),
        ("http_loopback", "http://127.0.0.1:18080"),
        ("host_with_path", "registry-1.docker.io/evil"),
        ("empty", ""),
    ]
    for label, up_reg in bad_upstreams:
        path = os.path.join(td, f"bad-up-{label}.toml")
        with open(path, "w") as f:
            f.write(f'''
[[images]]
name = "valid_first"
upstream_registry = "registry-1.docker.io"
upstream_repo = "library/python"
upstream_tag = "3.12-slim"
mirror_repo = "ghcr.io/carrick-sh/ci-mirror/python"
mirror_tag = "3.12-slim-arm64"
digest = "{VALID_DIGEST}"
media_type = "application/vnd.oci.image.manifest.v1+json"

[[images]]
name = "bad_second"
upstream_registry = "{up_reg}"
upstream_repo = "library/registry"
upstream_tag = "2"
mirror_repo = "ghcr.io/carrick-sh/ci-mirror/registry"
mirror_tag = "2"
digest = "{VALID_DIGEST_2}"
media_type = "application/vnd.oci.image.index.v1+json"
''')
        for extra in ([], ["--dry-run"], ["--verify-only"]):
            rc, _, err, reqs = run_main_no_network(["--manifest", path, *extra])
            assert rc != 0, (
                f"disallowed upstream {label} ({up_reg!r}) with {extra} must be refused"
            )
            assert reqs == [], (
                f"disallowed upstream {label} ({up_reg!r}) with {extra} made network requests: {reqs}"
            )
            assert "registry-1.docker.io" in err, (
                f"disallowed upstream {label} error must cite required upstream registry, got:\n{err}"
            )
        sub = subprocess.run(["python3", script, "--manifest", path, "--dry-run"], capture_output=True, text=True)
        assert sub.returncode != 0, f"subprocess must refuse disallowed upstream {label}"

    # 4. Direct helper/client calls must also enforce the boundary with zero network requests.
    for bad_url in ("http://ghcr.io", "https://evil.example", "https://ghcr.io/v2"):
        try:
            mod.RegistryClient(bad_url)
            raise AssertionError(f"RegistryClient must refuse {bad_url!r}")
        except ValueError:
            pass
    try:
        mod.RegistryClient("https://registry-1.docker.io", username="u", password="secret")
        raise AssertionError("RegistryClient must refuse attaching mirror credentials to upstream registry")
    except ValueError:
        pass
    ghcr_client = mod.RegistryClient("https://ghcr.io")
    up_client = mod.RegistryClient("https://registry-1.docker.io")
    for bad_path in ("carrick-sh/prod/python", "other-org/ci-mirror/python", "carrick-sh/ci-mirror/../prod"):
        try:
            mod.verify_mirror_manifest(ghcr_client, bad_path, VALID_DIGEST)
            raise AssertionError(f"verify_mirror_manifest must refuse {bad_path!r}")
        except ValueError:
            pass
        try:
            mod.mirror_manifest_recursive(up_client, "library/python", ghcr_client, bad_path, VALID_DIGEST, None, dry_run=False)
            raise AssertionError(f"mirror_manifest_recursive must refuse {bad_path!r}")
        except ValueError:
            pass
    try:
        mod.verify_mirror_manifest(up_client, "carrick-sh/ci-mirror/python", VALID_DIGEST)
        raise AssertionError("verify_mirror_manifest must refuse non-GHCR mirror client")
    except ValueError:
        pass
    try:
        mod.mirror_manifest_recursive(ghcr_client, "library/python", ghcr_client, "carrick-sh/ci-mirror/python", VALID_DIGEST, None, dry_run=False)
        raise AssertionError("mirror_manifest_recursive must refuse GHCR as upstream client")
    except ValueError:
        pass

print("REFUSAL_HARNESS_OK")
"#;

    let out = std::process::Command::new("python3")
        .args(["-c", harness, script.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "mirror script refusal harness failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("REFUSAL_HARNESS_OK"));
}

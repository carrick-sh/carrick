#![allow(clippy::unwrap_used, clippy::expect_used)]

#[test]
fn only_trusted_warmer_publishes_bounded_shared_compiler_caches() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let documents = yaml_rust2::YamlLoader::load_from_str(&text).unwrap();
    let workflow = &documents[0];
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
                assert!(step["with"]["shared-key"]
                    .as_str()
                    .unwrap()
                    .ends_with("-v2"));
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
                assert!(step["with"]["key"]
                    .as_str()
                    .unwrap()
                    .contains("hashFiles('Cargo.lock', 'rust-toolchain.toml')"));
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
    let families = warmer["strategy"]["matrix"]["include"].as_vec().unwrap();
    assert_eq!(families.len(), 3);
    assert!(families
        .iter()
        .all(|f| !f["runner"].as_str().unwrap().contains("self-hosted")));
}

#[test]
fn cross_toolchain_installs_restore_their_package_cache_first() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let workflow = &yaml_rust2::YamlLoader::load_from_str(&text).unwrap()[0];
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
            assert!(save["uses"]
                .as_str()
                .is_some_and(|uses| uses.starts_with("actions/cache/save@")));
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
    assert!(jobs["xtask-tests-build"]["steps"]
        .as_vec()
        .unwrap()
        .iter()
        .any(|s| s["run"].as_str() == Some("just ci-build-xtask-tests")));
    for job in ["lint-gates", "lint-domains", "portable"] {
        assert!(jobs[job]["needs"]
            .as_vec()
            .unwrap()
            .iter()
            .any(|n| n.as_str() == Some("xtask-tests-build")));
        assert!(jobs[job]["steps"]
            .as_vec()
            .unwrap()
            .iter()
            .any(|s| s["with"]["name"].as_str() == Some("xtask-tests-linux-x64")));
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
    assert!(!changes["steps"]
        .as_vec()
        .unwrap()
        .iter()
        .any(|s| s["run"].as_str() == Some("just ci-prebuild-xtask")));
    let steps = jobs["lint-clippy"]["steps"].as_vec().unwrap();
    assert!(steps
        .iter()
        .any(|s| s["run"].as_str() == Some("just clippy")));
    assert!(!steps
        .iter()
        .any(|s| s["run"].as_str() == Some("just clippy-linux")));
}

#[test]
fn warm_tail_replays_consumer_xtask_builds_after_eviction_pressure() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let documents = yaml_rust2::YamlLoader::load_from_str(&text).unwrap();
    let warmer = &documents[0]["jobs"]["cache-warm"];
    let families = warmer["strategy"]["matrix"]["include"].as_vec().unwrap();
    for (family, cap) in [
        ("linux-x64", "3G"),
        ("darwin-hosted", "2G"),
        ("linux-arm64", "512M"),
    ] {
        assert_eq!(
            families
                .iter()
                .find(|f| f["family"].as_str() == Some(family))
                .unwrap()["cache-size"]
                .as_str(),
            Some(cap)
        );
    }
    let script = warmer["steps"]
        .as_vec()
        .unwrap()
        .iter()
        .filter_map(|s| s["run"].as_str())
        .find(|run| run.contains("case \"$FAMILY\""))
        .unwrap();
    for (family, last) in [
        ("linux-x64", "just ci-build-xtask-tests"),
        ("darwin-hosted", "just test-xtask --no-run"),
    ] {
        let block = script
            .split(&format!("{family})"))
            .nth(1)
            .unwrap()
            .split(";;")
            .next()
            .unwrap();
        let commands: Vec<_> = block
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        let clean = commands
            .iter()
            .position(|l| *l == "cargo clean")
            .expect("Cargo freshness must not bypass sccache LRU refresh");
        let lean = commands
            .iter()
            .position(|l| *l == "just ci-prebuild-xtask")
            .unwrap();
        let finish = commands.iter().position(|l| *l == last).unwrap();
        assert!(clean < lean && lean < finish);
        for graph in [
            "just xtask test-batch --no-run test",
            "just xtask test-batch --no-run test-integration",
        ] {
            let position = commands
                .iter()
                .position(|command| *command == graph)
                .unwrap();
            assert!(
                lean < position && position < finish,
                "{family}: shard graphs must survive overflow"
            );
        }

        assert_eq!(
            commands.last().copied(),
            Some(last),
            "nothing may evict the critical tail"
        );
        assert!(commands[lean + 1].starts_with("export CARRICK_XTASK_BIN="));
        assert!(
            !block.contains("CARGO_TARGET_DIR="),
            "cache keys must match consumers"
        );
    }
    let arm = script
        .split("linux-arm64)")
        .nth(1)
        .unwrap()
        .split(";;")
        .next()
        .unwrap();
    assert!(
        arm.lines()
            .any(|line| line.trim() == "just ci-prebuild-xtask"),
        "ARM consumers cannot use the x64 artifact"
    );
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
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let workflow = &yaml_rust2::YamlLoader::load_from_str(&text).unwrap()[0];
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
            assert_eq!(
                step["if"].as_str(),
                Some("steps.compiler-cache.outputs.backend == 'gha'"),
                "{job}: GitHub cache steps run only on the fallback backend"
            );
            if step["uses"]
                .as_str()
                .is_some_and(|uses| uses.starts_with("actions/cache/save@"))
            {
                continue;
            }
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
        cache_consumers(workflow),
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
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let workflow = &yaml_rust2::YamlLoader::load_from_str(&text).unwrap()[0];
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
    assert!(workflow["jobs"]["changes"]["outputs"]["macos_runner"]
        .as_str()
        .unwrap()
        .ends_with("|| '\"macos-15\"' }}"));
}

/// Every R2 reader starts its server once sccache is installed and the
/// backend is chosen, before the job's first compile (#961): a lazily started
/// server fails the first compile when R2 has a transient fault.
#[test]
fn r2_jobs_start_the_compiler_cache_after_install_and_selection() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let workflow = &yaml_rust2::YamlLoader::load_from_str(&text).unwrap()[0];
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
    assert!(env.is_empty());
    assert_eq!(
        calls, "--start-server idle=0\n",
        "started once, never idles out"
    );

    // A transient R2 fault: one retry, then the reader compiles uncached.
    let (code, env, calls, stdout) = run("transient", "READ_ONLY", &stub);
    assert_eq!(code, Some(0));
    assert_eq!(env, "CARRICK_SCCACHE=0\n");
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
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let workflow = &yaml_rust2::YamlLoader::load_from_str(&text).unwrap()[0];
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
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let workflow = &yaml_rust2::YamlLoader::load_from_str(&text).unwrap()[0];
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
        let out = std::process::Command::new(root.join("scripts/ci/compiler-cache-start-local.sh"))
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
        let mut command =
            std::process::Command::new(root.join("scripts/ci/compiler-cache-start-local.sh"));
        command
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
    assert!(std::process::Command::new("rustc")
        .arg(&source)
        .arg("-o")
        .arg(&fake)
        .status()
        .unwrap()
        .success());
    let socket = dir.path().join("job.sock");
    let spawn = || {
        std::process::Command::new(root.join("scripts/ci/compiler-cache-start-local.sh"))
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
    let mut first = spawn();
    let mut second = spawn();
    assert!(first.wait().unwrap().success());
    assert!(second.wait().unwrap().success());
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
            !step["uses"].as_str().is_some_and(|uses| {
                uses.starts_with("actions/cache/save@") || uses.starts_with("actions/cache@")
            })
        }),
        "prepare-cargo is a reader and must never save caches"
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

    let ci_text = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let ci = &yaml_rust2::YamlLoader::load_from_str(&ci_text).unwrap()[0];
    let warm_steps = ci["jobs"]["cache-warm"]["steps"].as_vec().unwrap();
    let warm_prepare_index = warm_steps
        .iter()
        .position(|step| step["uses"].as_str() == Some("./.github/actions/prepare-cargo"))
        .expect("cache-warm must run prepare-cargo to prefetch every lockfile");
    let warm_save_index = warm_steps
        .iter()
        .position(|step| {
            step["uses"]
                .as_str()
                .is_some_and(|uses| uses.starts_with("actions/cache/save@"))
                && step["with"]["key"]
                    .as_str()
                    .is_some_and(|key| key.starts_with("cargo-registry-v1-"))
        })
        .expect("cache-warm must publish the shared Cargo registry cache");
    assert!(
        warm_prepare_index < warm_save_index,
        "cache-warm must prefetch all lockfiles before saving the registry cache"
    );
    let warm_save = &warm_steps[warm_save_index];
    assert_eq!(
        warm_save["with"]["key"].as_str(),
        Some(restore_key),
        "cache-warm save key must match prepare-cargo restore key"
    );
    let warm_save_path = warm_save["with"]["path"].as_str().unwrap();
    assert!(
        warm_save_path.contains("/registry/cache"),
        "{warm_save_path}"
    );
    assert!(
        warm_save_path.contains("/registry/index"),
        "{warm_save_path}"
    );
    let warm_save_if = warm_save["if"].as_str().unwrap();
    assert!(warm_save_if.contains("linux-x64"), "{warm_save_if}");
    assert!(
        warm_save_if.contains("registry-cache-hit != 'true'"),
        "{warm_save_if}"
    );

    let kr_text =
        std::fs::read_to_string(root.join(".github/workflows/kernel-runtime.yml")).unwrap();
    assert!(
        !ci_text.contains("CARGO_NET_RETRY=0"),
        "ci.yml must not disable Cargo network retries during cache preparation"
    );
    assert!(
        !kr_text.contains("CARGO_NET_RETRY=0"),
        "kernel-runtime.yml must not disable Cargo network retries during cache preparation"
    );
}

//! Verifies the committed ladder programs against their source and real Linux output.

use carrick_ladder::native::{
    NativeRecord, RecordError, RecordStatus, compare_run, parse_and_verify_program, sha256_hex,
};

#[cfg(target_os = "linux")]
fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("carrick-ladder-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn the_programs_are_built_from_their_source() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::programs::{self, ProgramKind, TargetArch};
        use std::{fs, process::Command};

        let rustc = programs::rustc_version();
        let dir1 = unique_temp_dir("repro-a");
        let dir2 = unique_temp_dir("repro-b");
        for spec in programs::all() {
            let src = programs::source_path(spec);
            let fmt = Command::new("rustfmt")
                .args(["--edition", "2024", "--check"])
                .arg(&src)
                .output()
                .expect("run rustfmt on program source");
            assert!(
                fmt.status.success(),
                "{} is not rustfmt-clean:\n{}",
                src.display(),
                String::from_utf8_lossy(&fmt.stderr)
            );
            for arch in TargetArch::ALL {
                let built1 = programs::build(spec, arch, &dir1).unwrap_or_else(|e| {
                    panic!(
                        "build {} for {} with {rustc} failed: {e:?}",
                        spec.name,
                        arch.name()
                    )
                });
                let built2 = programs::build(spec, arch, &dir2).unwrap_or_else(|e| {
                    panic!(
                        "rebuild {} for {} with {rustc} failed: {e:?}",
                        spec.name,
                        arch.name()
                    )
                });
                assert_eq!(
                    sha256_hex(&built1),
                    sha256_hex(&built2),
                    "{} for {} was not byte-reproducible across two directories using {rustc} ({} B vs {} B)",
                    spec.name,
                    arch.name(),
                    built1.len(),
                    built2.len()
                );
                let committed = programs::committed_bytes(spec, arch).unwrap_or_else(|e| {
                    panic!(
                        "read committed {} for {} failed: {e}",
                        spec.name,
                        arch.name()
                    )
                });
                assert_eq!(
                    sha256_hex(&built1),
                    sha256_hex(&committed),
                    "committed {} for {} does not match source build using {rustc} (built {} B, committed {} B)",
                    spec.name,
                    arch.name(),
                    built1.len(),
                    committed.len()
                );
                if spec.kind == ProgramKind::Toy {
                    assert!(
                        committed.len() <= carrick_ladder::toy::MAX_CODE,
                        "{} for {} exceeds MAX_CODE",
                        spec.name,
                        arch.name()
                    );
                }
            }
        }
        let _ = fs::remove_dir_all(&dir1);
        let _ = fs::remove_dir_all(&dir2);
    }
}

#[test]
fn every_record_is_for_the_program_beside_it() {
    use carrick_ladder::{
        native::{load_and_verify_program, record_path},
        programs::{LINUX, TargetArch, committed_bytes},
    };
    for spec in LINUX {
        let program = committed_bytes(spec, TargetArch::Aarch64).expect("read committed program");
        let path = record_path(spec, TargetArch::Aarch64);
        let record =
            load_and_verify_program(&path, spec.name, "aarch64", &program).expect(spec.name);
        for (text, sha) in [
            (record.stdout, record.stdout_sha256),
            (record.stderr, record.stderr_sha256),
        ] {
            assert!(
                text.is_none_or(|text| sha256_hex(text.as_bytes()) == sha),
                "{}",
                spec.name
            );
        }
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn native_linux_agrees_with_the_record() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            native::{
                self, load_and_verify_program, record_from_run, record_path, run_three_times,
            },
            programs::{self, TargetArch},
        };
        use std::{fs, os::unix::fs::PermissionsExt};

        let arch = TargetArch::host().expect("supported Linux architecture");
        let kernel = native::linux_kernel_release().expect("read kernel release");
        let work = unique_temp_dir("native");
        eprintln!("native linux kernel={kernel} arch={}", arch.name());

        let mut missing = Vec::new();
        for spec in programs::LINUX {
            let bytes = programs::committed_bytes(spec, arch).expect("read committed program");
            let exe = work.join(spec.name);
            fs::write(&exe, &bytes).expect("write temp executable");
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).expect("chmod executable");

            let run = run_three_times(&exe)
                .unwrap_or_else(|e| panic!("{} failed stability check: {e:?}", spec.name));
            eprintln!(
                "program={} status={:?} stdout_bytes={} stdout_sha256={} stderr_bytes={} stderr_sha256={}",
                spec.name,
                run.status,
                run.stdout_bytes,
                run.stdout_sha256,
                run.stderr_bytes,
                run.stderr_sha256
            );

            match arch {
                TargetArch::X86_64 => {
                    // x86-64 runs natively on KVM hosts, so no committed x86-64 JSON record is
                    // stored; assert the observed contract and compare `edges` with arm64.
                    match spec.name {
                        "hello" => {
                            assert_eq!(run.status, RecordStatus::Exited(7));
                            assert_eq!(run.stdout.as_deref(), Some("hello from carrick\n"));
                            assert_eq!(run.stderr.as_deref(), Some("hello stderr\n"));
                        }
                        "edges" => {
                            assert_eq!(run.status, RecordStatus::Exited(0));
                            assert_eq!(run.stderr_bytes, 0);
                            let arm_bytes = programs::committed_bytes(spec, TargetArch::Aarch64)
                                .expect("read arm64 edges");
                            let arm = load_and_verify_program(
                                &record_path(spec, TargetArch::Aarch64),
                                spec.name,
                                "aarch64",
                                &arm_bytes,
                            )
                            .expect("load arm64 edges record");
                            let got = run.stdout.as_deref().expect("x86_64 edges utf-8 stdout");
                            let want = arm.stdout.as_deref().expect("arm64 edges utf-8 stdout");
                            eprintln!("edges stdout:\n{got}");
                            let got_lines: Vec<&str> = got.lines().collect();
                            let want_lines: Vec<&str> = want.lines().collect();
                            assert_eq!(
                                got_lines.len(),
                                want_lines.len(),
                                "edges line count differed between x86_64 and arm64"
                            );
                            for (x86_line, arm_line) in got_lines.iter().zip(want_lines.iter()) {
                                if let Some(name @ ("last47_zero" | "bit47_zero" | "bit48_zero")) =
                                    x86_line.split_whitespace().next()
                                {
                                    assert_eq!(*x86_line, format!("{name} -14"));
                                    assert_eq!(*arm_line, format!("{name} 0"));
                                } else {
                                    assert_eq!(x86_line, arm_line, "edges diverged from arm64");
                                }
                            }
                        }
                        "fault" => {
                            assert_eq!(run.status, RecordStatus::Signalled(11));
                            assert_eq!(run.stdout_bytes, 0);
                            assert_eq!(run.stderr_bytes, 0);
                        }
                        "calls" => {
                            assert_eq!(run.status, RecordStatus::Exited(0));
                            assert_eq!(run.stdout_bytes, 0);
                            assert_eq!(run.stderr_bytes, 0);
                        }
                        "lines" => {
                            assert_eq!(run.status, RecordStatus::Exited(0));
                            assert_eq!(run.stdout_bytes, 4_000_000 * 23);
                            assert_eq!(run.stderr_bytes, 0);
                        }
                        other => panic!("unexpected program {other}"),
                    }
                }
                TargetArch::Aarch64 => {
                    let path = record_path(spec, arch);
                    if !path.exists() {
                        let observed = record_from_run(spec, arch, &bytes, kernel.clone(), &run);
                        let json =
                            serde_json::to_string_pretty(&observed).expect("serialize record");
                        eprintln!("MISSING RECORD {}\n{json}\nEND RECORD", path.display());
                        missing.push(path.display().to_string());
                        continue;
                    }
                    let record = load_and_verify_program(&path, spec.name, arch.name(), &bytes)
                        .unwrap_or_else(|e| panic!("record check failed for {}: {e:?}", spec.name));
                    compare_run(&record, &kernel, &run)
                        .unwrap_or_else(|e| panic!("native run diverged for {}: {e:?}", spec.name));
                }
            }
        }

        let _ = fs::remove_dir_all(&work);
        assert!(
            missing.is_empty(),
            "missing real arm64 native records (printed above): {missing:?}"
        );
    }
}

#[test]
fn a_record_for_another_program_is_refused() {
    use carrick_ladder::native::RunDigest;

    let real = b"program-a-bytes";
    let other = b"program-b-bytes";
    let record = NativeRecord {
        program: "hello".to_owned(),
        arch: "aarch64".to_owned(),
        program_sha256: sha256_hex(real),
        kernel: "6.8.0".to_owned(),
        status: RecordStatus::Exited(7),
        stdout_bytes: 0,
        stdout_sha256: sha256_hex(b""),
        stdout: Some(String::new()),
        stderr_bytes: 0,
        stderr_sha256: sha256_hex(b""),
        stderr: Some(String::new()),
    };
    let json = serde_json::to_string(&record).expect("serialize");

    // Matching program succeeds.
    assert_eq!(
        parse_and_verify_program(&json, "hello", "aarch64", real).expect("matching record"),
        record
    );

    // A different kernel version is noted but does not fail when answers match.
    let run = RunDigest {
        status: RecordStatus::Exited(7),
        stdout_bytes: 0,
        stdout_sha256: sha256_hex(b""),
        stdout: Some(String::new()),
        stderr_bytes: 0,
        stderr_sha256: sha256_hex(b""),
        stderr: Some(String::new()),
    };
    assert!(compare_run(&record, "7.0.0-1020-azure", &run).is_ok());

    // Inline text that disagrees with its own digest is refused on load.
    let mut bad_text = record.clone();
    bad_text.stdout = Some("tampered".to_owned());
    let bad_text_json = serde_json::to_string(&bad_text).expect("serialize");
    assert!(matches!(
        parse_and_verify_program(&bad_text_json, "hello", "aarch64", real),
        Err(RecordError::OutputMismatch { .. })
    ));

    // Different program bytes are refused.
    assert!(matches!(
        parse_and_verify_program(&json, "hello", "aarch64", other),
        Err(RecordError::ProgramMismatch { expected, found })
            if expected == sha256_hex(real) && found == sha256_hex(other)
    ));

    // Different program name is refused.
    assert!(matches!(
        parse_and_verify_program(&json, "edges", "aarch64", real),
        Err(RecordError::ProgramNameMismatch { .. })
    ));

    // Different arch is refused.
    assert!(matches!(
        parse_and_verify_program(&json, "hello", "x86_64", real),
        Err(RecordError::ArchMismatch { .. })
    ));

    // Corrupted JSON is refused.
    assert!(matches!(
        parse_and_verify_program("{not json", "hello", "aarch64", real),
        Err(RecordError::Json(_))
    ));
}

#[cfg(unix)]
#[test]
fn run_once_times_out_on_a_hung_program() {
    use carrick_ladder::native::run_once_with_timeout;
    use std::{fs, io::ErrorKind, os::unix::fs::PermissionsExt, time::Duration};

    let dir = std::env::temp_dir().join(format!("carrick-ladder-timeout-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let script = dir.join("hang.sh");
    fs::write(&script, "#!/bin/sh\nwhile :; do :; done\n").expect("write script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod script");

    let err = run_once_with_timeout(&script, Duration::from_millis(150))
        .expect_err("hung script must time out");
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert!(
        err.to_string().contains("exit"),
        "timeout error must name what did not finish: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

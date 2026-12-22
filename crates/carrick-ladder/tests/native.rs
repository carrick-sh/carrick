//! Verifies the committed ladder programs against their source and real Linux output.

use carrick_ladder::native::{
    NativeRecord, RecordError, RecordStatus, parse_and_verify_program, sha256_hex,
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

#[cfg(target_os = "linux")]
#[test]
fn the_programs_are_built_from_their_source() {
    use carrick_ladder::programs::{self, ProgramKind, TargetArch};
    use std::fs;
    let dir1 = unique_temp_dir("repro-a");
    let dir2 = unique_temp_dir("repro-b");
    for spec in programs::ALL {
        for arch in TargetArch::ALL {
            let built1 = programs::build(spec, arch, &dir1).unwrap_or_else(|e| {
                panic!("build {} for {} failed: {e:?}", spec.name, arch.name())
            });
            let built2 = programs::build(spec, arch, &dir2).unwrap_or_else(|e| {
                panic!("rebuild {} for {} failed: {e:?}", spec.name, arch.name())
            });
            assert_eq!(
                built1,
                built2,
                "{} for {} was not byte-reproducible across two directories",
                spec.name,
                arch.name()
            );
            let committed = programs::committed_bytes(spec, arch).unwrap_or_else(|e| {
                panic!(
                    "read committed {} for {} failed: {e}",
                    spec.name,
                    arch.name()
                )
            });
            assert_eq!(
                built1,
                committed,
                "committed {} for {} does not match source build",
                spec.name,
                arch.name()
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

#[cfg(not(target_os = "linux"))]
#[test]
fn the_programs_are_built_from_their_source() {
    eprintln!(
        "skipped on {}: rebuilding and comparing committed Linux/toy binaries runs on Linux",
        std::env::consts::OS
    );
}

#[cfg(target_os = "linux")]
#[test]
fn native_linux_agrees_with_the_record() {
    use carrick_ladder::{
        native::{
            self, compare_run, load_and_verify_program, record_from_run, record_path,
            run_three_times,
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
                // x86-64 runs natively on KVM hosts, so no committed JSON record is needed;
                // still assert the observed contract for every program on real Linux.
                match spec.name {
                    "hello" => {
                        assert_eq!(run.status, RecordStatus::Exited(7));
                        assert_eq!(run.stdout.as_deref(), Some("hello from carrick\n"));
                        assert_eq!(run.stderr.as_deref(), Some("hello stderr\n"));
                    }
                    "edges" => {
                        assert_eq!(run.status, RecordStatus::Exited(0));
                        assert_eq!(run.stderr_bytes, 0);
                        eprintln!(
                            "edges stdout:\n{}",
                            run.stdout.as_deref().unwrap_or("<non-utf8>")
                        );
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
                    let json = serde_json::to_string_pretty(&observed).expect("serialize record");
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

#[cfg(not(target_os = "linux"))]
#[test]
fn native_linux_agrees_with_the_record() {
    eprintln!(
        "skipped on {}: native Linux programs cannot execute outside Linux",
        std::env::consts::OS
    );
}

#[test]
fn a_record_for_another_program_is_refused() {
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

#[test]
fn flat_toy_extractor_refuses_non_pic_and_oversized() {
    use carrick_ladder::programs::extract_flat_code;

    let make_elf = |ph_type: u32, filesz: u64, sh_type: Option<u32>| -> Vec<u8> {
        let sh_count = if sh_type.is_some() { 1usize } else { 0usize };
        let shoff = 64 + 56;
        let body_off = shoff + sh_count * 64;
        let total = body_off + usize::try_from(filesz).unwrap();
        let mut elf = vec![0u8; total];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes()); // e_entry
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes()); // e_shoff
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf[60..62].copy_from_slice(&(sh_count as u16).to_le_bytes()); // e_shnum
        elf[64..68].copy_from_slice(&ph_type.to_le_bytes());
        elf[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        elf[72..80].copy_from_slice(&(body_off as u64).to_le_bytes());
        elf[80..88].copy_from_slice(&0x40_1000u64.to_le_bytes());
        elf[96..104].copy_from_slice(&filesz.to_le_bytes());
        elf[104..112].copy_from_slice(&filesz.to_le_bytes());
        if let Some(st) = sh_type {
            elf[shoff + 4..shoff + 8].copy_from_slice(&st.to_le_bytes());
        }
        elf
    };

    assert_eq!(
        extract_flat_code(&make_elf(1, 16, None))
            .expect("valid flat code")
            .len(),
        16
    );
    assert!(extract_flat_code(&make_elf(1, 257, None)).is_err());
    assert!(extract_flat_code(&make_elf(2, 16, None)).is_err()); // PT_DYNAMIC
    assert!(extract_flat_code(&make_elf(1, 16, Some(4))).is_err()); // SHT_RELA
}

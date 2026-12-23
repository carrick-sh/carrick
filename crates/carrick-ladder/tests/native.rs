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

        let dir1 = unique_temp_dir("repro-a");
        let dir2 = unique_temp_dir("repro-b");
        let rustc = programs::rustc_version(&dir1);
        for spec in programs::all() {
            let src = programs::source_path(spec);
            let fmt = Command::new("rustfmt")
                .args(["--edition", "2024", "--check"])
                .arg(&src)
                .output()
                .expect("run rustfmt on program source");
            assert!(
                fmt.status.success(),
                "{} is not rustfmt-clean:\n{}{}",
                src.display(),
                String::from_utf8_lossy(&fmt.stdout),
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

        let arch = TargetArch::host().expect("supported Linux architecture");
        let kernel = native::linux_kernel_release().expect("read kernel release");
        eprintln!("native linux kernel={kernel} arch={}", arch.name());

        let mut missing = Vec::new();
        for spec in programs::LINUX {
            let bytes = programs::committed_bytes(spec, arch).expect("read committed program");
            let exe = programs::committed_path(spec, arch);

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
                            #[cfg(not(target_arch = "x86_64"))]
                            unreachable!("TargetArch::host() returned X86_64 on non-x86_64");
                            #[cfg(target_arch = "x86_64")]
                            {
                                assert_eq!(run.status, RecordStatus::Exited(0));
                                assert_eq!(run.stderr_bytes, 0);
                                let arm_bytes =
                                    programs::committed_bytes(spec, TargetArch::Aarch64)
                                        .expect("read arm64 edges");
                                let arm = load_and_verify_program(
                                    &record_path(spec, TargetArch::Aarch64),
                                    spec.name,
                                    "aarch64",
                                    &arm_bytes,
                                )
                                .expect("load arm64 edges record");
                                let paging = detect_x86_paging(&kernel);
                                eprintln!("edges paging={}", paging.describe());
                                let got = run.stdout_raw.as_deref().unwrap_or_else(|| {
                                    panic!(
                                        "x86_64 edges stdout ({} bytes) exceeded inline capture; paging={} kernel={kernel}",
                                        run.stdout_bytes,
                                        paging.describe()
                                    )
                                });
                                let want = arm.stdout.as_deref().expect("arm64 edges utf-8 stdout");
                                if let Err(detail) = compare_x86_edges(got, want, &paging, &kernel)
                                {
                                    panic!("{detail}");
                                }
                                if paging.mode == X86PagingMode::FourLevel
                                    && let Some(text) = run.stdout.as_deref()
                                {
                                    eprintln!("edges stdout:\n{text}");
                                } else {
                                    eprintln!(
                                        "edges stdout ({} bytes, sha256={})",
                                        run.stdout_bytes, run.stdout_sha256
                                    );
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
        stdout_raw: Some(Vec::new()),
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
    use std::{io::ErrorKind, path::Path, time::Duration};

    let err = run_once_with_timeout(Path::new("/usr/bin/yes"), Duration::from_millis(150))
        .expect_err("hung program must time out");
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert!(
        err.to_string().contains("exit"),
        "timeout error must name what did not finish: {err}"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum X86PagingMode {
    FourLevel,
    FiveLevel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MmapProbe {
    Mapped,
    AlreadyExists,
    OutOfRange,
    UnexpectedErrno(i32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct X86PagingInfo {
    mode: X86PagingMode,
    cpu_la57: bool,
    address_sizes: String,
}

impl X86PagingInfo {
    fn describe(&self) -> String {
        let kind = match self.mode {
            X86PagingMode::FourLevel => "4-level (2^47)",
            X86PagingMode::FiveLevel => "5-level (la57, 2^56)",
        };
        format!(
            "{kind}; cpu la57={}; address sizes: {}",
            self.cpu_la57, self.address_sizes
        )
    }
}

fn parse_cpuinfo_and_classify(cpuinfo: &str, probe: MmapProbe) -> Result<X86PagingInfo, String> {
    let mut cpu_la57 = None;
    let mut address_sizes = None;
    for line in cpuinfo.lines() {
        if line.trim().is_empty() && (cpu_la57.is_some() || address_sizes.is_some()) {
            break;
        }
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        match key.trim() {
            "flags" => cpu_la57 = Some(val.split_whitespace().any(|flag| flag == "la57")),
            "address sizes" => address_sizes = Some(val.trim().to_owned()),
            _ => {}
        }
    }
    let cpu_la57 = cpu_la57.ok_or_else(|| "missing `flags` line in /proc/cpuinfo".to_owned())?;
    let address_sizes = address_sizes.unwrap_or_else(|| "unknown".to_owned());
    let mode = match (cpu_la57, probe) {
        (_, MmapProbe::OutOfRange) => X86PagingMode::FourLevel,
        (true, MmapProbe::Mapped | MmapProbe::AlreadyExists) => X86PagingMode::FiveLevel,
        (false, MmapProbe::Mapped | MmapProbe::AlreadyExists) => {
            return Err(format!(
                "kernel allowed mmap at 1<<48 ({probe:?}) even though /proc/cpuinfo lacks `la57` (address sizes: {address_sizes})"
            ));
        }
        (_, MmapProbe::UnexpectedErrno(errno)) => {
            return Err(format!(
                "unexpected errno {errno} from mmap(1<<48, MAP_FIXED_NOREPLACE); cpu la57={cpu_la57}, address sizes: {address_sizes}"
            ));
        }
    };
    Ok(X86PagingInfo {
        mode,
        cpu_la57,
        address_sizes,
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn probe_mmap_above_47() -> MmapProbe {
    const SYS_MMAP: u64 = 9;
    const SYS_MUNMAP: u64 = 11;
    const PROBE_ADDR: u64 = 1 << 48;
    const PAGE_SIZE: u64 = 4096;
    const PROT_NONE: u64 = 0;
    const MAP_PRIVATE: u64 = 0x02;
    const MAP_ANONYMOUS: u64 = 0x20;
    const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
    const ENOMEM: i32 = 12;
    const EEXIST: i32 = 17;

    let ret: isize;
    // SAFETY: Linux x86-64 raw `mmap(1<<48, 4096, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE, -1, 0)`
    // cannot replace any existing mapping and touches no Rust memory.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MMAP => ret,
            in("rdi") PROBE_ADDR,
            in("rsi") PAGE_SIZE,
            in("rdx") PROT_NONE,
            in("r10") MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            in("r8") u64::MAX,
            in("r9") 0u64,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    if (-4095..=-1).contains(&ret) {
        return match (-ret) as i32 {
            ENOMEM => MmapProbe::OutOfRange,
            EEXIST => MmapProbe::AlreadyExists,
            other => MmapProbe::UnexpectedErrno(other),
        };
    }
    assert_eq!(
        ret as u64, PROBE_ADDR,
        "MAP_FIXED_NOREPLACE returned unexpected address {ret:#x}"
    );
    let unmap_ret: isize;
    // SAFETY: unmaps the single PROT_NONE page created immediately above.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MUNMAP => unmap_ret,
            in("rdi") PROBE_ADDR,
            in("rsi") PAGE_SIZE,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    assert_eq!(unmap_ret, 0, "munmap(1<<48, 4096) failed: {unmap_ret}");
    MmapProbe::Mapped
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn detect_x86_paging(kernel: &str) -> X86PagingInfo {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_else(|e| {
        panic!("read /proc/cpuinfo failed on kernel={kernel}: {e}");
    });
    let probe = probe_mmap_above_47();
    parse_cpuinfo_and_classify(&cpuinfo, probe).unwrap_or_else(|e| {
        panic!("failed to determine x86-64 paging mode on kernel={kernel}: {e}")
    })
}

fn format_bytes_preview(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    if bytes.is_ascii() && !bytes.iter().any(u8::is_ascii_control) {
        return format!("{text:?}");
    }
    let hex_len = bytes.len().min(32);
    let mut hex = String::with_capacity(hex_len * 3);
    for (i, b) in bytes.iter().take(hex_len).enumerate() {
        if i > 0 {
            hex.push(' ');
        }
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let suffix = if bytes.len() > hex_len { " ..." } else { "" };
    let shown_text: String = text.chars().take(80).collect();
    let text_suffix = if text.chars().count() > 80 { "..." } else { "" };
    format!(
        "({} bytes, non-utf8/control; text={shown_text:?}{text_suffix}; hex=[{hex}{suffix}])",
        bytes.len()
    )
}

fn compare_lines(
    got: &[u8],
    want: &[u8],
    start_line: usize,
    paging: &X86PagingInfo,
    kernel: &str,
) -> Result<(), String> {
    let got_lines: Vec<&[u8]> = got.split(|&b| b == b'\n').collect();
    let want_lines: Vec<&[u8]> = want.split(|&b| b == b'\n').collect();
    for (idx, (g, w)) in got_lines.iter().zip(want_lines.iter()).enumerate() {
        if g != w {
            return Err(format!(
                "edges differed at line {} (paging={}; kernel={kernel}):\n  want: {}\n   got: {}",
                start_line + idx,
                paging.describe(),
                format_bytes_preview(w),
                format_bytes_preview(g)
            ));
        }
    }
    if got_lines.len() != want_lines.len() {
        let idx = got_lines.len().min(want_lines.len());
        let want_at = want_lines
            .get(idx)
            .map_or("<eof>".to_owned(), |l| format_bytes_preview(l));
        let got_at = got_lines
            .get(idx)
            .map_or("<eof>".to_owned(), |l| format_bytes_preview(l));
        return Err(format!(
            "edges line count differed at line {} (want {} segments, got {}; paging={}; kernel={kernel}):\n  want: {want_at}\n   got: {got_at}",
            start_line + idx,
            want_lines.len(),
            got_lines.len(),
            paging.describe(),
        ));
    }
    Ok(())
}

fn compare_cross_write<'a>(
    rest: &'a [u8],
    label: &[u8],
    line_no: usize,
    paging: &X86PagingInfo,
    kernel: &str,
) -> Result<(&'a [u8], &'a [u8]), String> {
    // DERIVED (not yet seen in full on a real 5-level host): on 5-level paging, `edges.x86_64` has
    // 3 mapped pages (0x400000..0x403000) with `msg` (`b"ok"`) at 0x400229, so `write(pipe, msg,
    // 1<<47|48)` copies two 4 KiB chunks (8,192 bytes) before crossing the unmapped hole at
    // 0x403000, matching the 25,236-byte total in run 51201729112.
    const CROSS_WRITE_LEN: usize = 8192;
    let label_str = String::from_utf8_lossy(label);
    if let Some((payload, tail)) = rest.split_at_checked(CROSS_WRITE_LEN)
        && let Some(after) = tail.strip_prefix(label)
    {
        if !payload.starts_with(b"ok") {
            return Err(format!(
                "edges differed at line {line_no} ({} payload did not start with b\"ok\"; paging={}; kernel={kernel}): got {}",
                label_str.trim_end(),
                paging.describe(),
                format_bytes_preview(payload)
            ));
        }
        return Ok((payload, after));
    }
    if let Some(pos) = rest.windows(label.len()).position(|w| w == label) {
        return Err(format!(
            "edges differed at line {line_no} (expected {CROSS_WRITE_LEN} bytes before {}; got {pos} bytes; paging={}; kernel={kernel})",
            format_bytes_preview(label.trim_ascii_end()),
            paging.describe()
        ));
    }
    let first_line = rest.split(|&b| b == b'\n').next().unwrap_or(rest);
    Err(format!(
        "edges differed at line {line_no} (paging={}; kernel={kernel}):\n  want: <{CROSS_WRITE_LEN} bytes starting with \"ok\"> followed by {}\n   got: {}",
        paging.describe(),
        format_bytes_preview(label.trim_ascii_end()),
        format_bytes_preview(first_line)
    ))
}

fn compare_x86_edges(
    got: &[u8],
    arm_want: &str,
    paging: &X86PagingInfo,
    kernel: &str,
) -> Result<(), String> {
    match paging.mode {
        X86PagingMode::FourLevel => {
            let mut want = String::with_capacity(arm_want.len() + 16);
            for line in arm_want.lines() {
                if let Some(name @ ("last47_zero" | "bit47_zero" | "bit48_zero")) =
                    line.split_whitespace().next()
                {
                    assert_eq!(line, format!("{name} 0"), "unexpected arm64 record line");
                    want.push_str(&format!("{name} -14\n"));
                } else {
                    want.push_str(line);
                    want.push('\n');
                }
            }
            if !arm_want.ends_with('\n') {
                want.pop();
            }
            compare_lines(got, want.as_bytes(), 1, paging, kernel)
        }
        X86PagingMode::FiveLevel => {
            const SPLIT_AFTER: &str = "len_i64max -14\n";
            const MIDDLE: &str = "len_cross47 -14\nlen_cross48 -14\n";
            let (arm_prefix, arm_rest) = arm_want
                .split_once(SPLIT_AFTER)
                .ok_or_else(|| "arm64 edges record missing `len_i64max -14`".to_owned())?;
            let arm_suffix = arm_rest
                .strip_prefix(MIDDLE)
                .ok_or_else(|| "arm64 edges record missing `len_cross47/48 -14`".to_owned())?;

            let mut want_prefix = String::with_capacity(arm_prefix.len() + SPLIT_AFTER.len());
            for line in arm_prefix.lines() {
                if line == "bit49_zero -14" {
                    want_prefix.push_str("bit49_zero 0\n");
                } else {
                    want_prefix.push_str(line);
                    want_prefix.push('\n');
                }
            }
            want_prefix.push_str(SPLIT_AFTER);
            let prefix_lines = want_prefix.lines().count();

            let Some((got_prefix, after_prefix)) = got.split_at_checked(want_prefix.len()) else {
                return compare_lines(got, want_prefix.as_bytes(), 1, paging, kernel);
            };
            compare_lines(got_prefix, want_prefix.as_bytes(), 1, paging, kernel)?;

            let (chunk47, after47) = compare_cross_write(
                after_prefix,
                b"len_cross47 8192\n",
                prefix_lines + 1,
                paging,
                kernel,
            )?;
            let (chunk48, after48) = compare_cross_write(
                after47,
                b"len_cross48 8192\n",
                prefix_lines + 2,
                paging,
                kernel,
            )?;
            if chunk47 != chunk48 {
                let first_diff = chunk47
                    .iter()
                    .zip(chunk48.iter())
                    .position(|(a, b)| a != b)
                    .unwrap_or(chunk47.len().min(chunk48.len()));
                return Err(format!(
                    "edges differed at line {} (len_cross48 payload differed from len_cross47 at byte {first_diff}; paging={}; kernel={kernel})",
                    prefix_lines + 2,
                    paging.describe()
                ));
            }
            compare_lines(
                after48,
                arm_suffix.as_bytes(),
                prefix_lines + 3,
                paging,
                kernel,
            )
        }
    }
}

#[test]
fn x86_paging_classification_requires_kernel_probe() {
    let no_la57 = "processor\t: 0\nflags\t\t: fpu sse lm\naddress sizes\t: 48 bits physical, 48 bits virtual\n";
    let with_la57 = "processor\t: 0\nflags\t\t: fpu la57 lm\naddress sizes\t: 52 bits physical, 57 bits virtual\n";

    let four = parse_cpuinfo_and_classify(no_la57, MmapProbe::OutOfRange).unwrap();
    assert_eq!(four.mode, X86PagingMode::FourLevel);
    assert!(!four.cpu_la57);

    // Hardware supports la57, kernel booted with 4-level paging (`no5lvl`).
    let no5lvl = parse_cpuinfo_and_classify(with_la57, MmapProbe::OutOfRange).unwrap();
    assert_eq!(no5lvl.mode, X86PagingMode::FourLevel);
    assert!(no5lvl.cpu_la57);

    let five = parse_cpuinfo_and_classify(with_la57, MmapProbe::Mapped).unwrap();
    assert_eq!(five.mode, X86PagingMode::FiveLevel);
    assert!(five.cpu_la57);

    let five_eexist = parse_cpuinfo_and_classify(with_la57, MmapProbe::AlreadyExists).unwrap();
    assert_eq!(five_eexist.mode, X86PagingMode::FiveLevel);

    assert!(parse_cpuinfo_and_classify(no_la57, MmapProbe::Mapped).is_err());
    assert!(parse_cpuinfo_and_classify(no_la57, MmapProbe::AlreadyExists).is_err());
    assert!(parse_cpuinfo_and_classify(with_la57, MmapProbe::UnexpectedErrno(22)).is_err());
}

#[test]
fn x86_edges_checks_both_paging_kinds_and_non_utf8_diffs() {
    use carrick_ladder::{
        native::{load_and_verify_program, record_path},
        programs::{LINUX, TargetArch, committed_bytes},
    };

    let spec = LINUX.iter().find(|s| s.name == "edges").unwrap();
    let arm_bytes = committed_bytes(spec, TargetArch::Aarch64).unwrap();
    let arm = load_and_verify_program(
        &record_path(spec, TargetArch::Aarch64),
        "edges",
        "aarch64",
        &arm_bytes,
    )
    .unwrap();
    let arm_want = arm.stdout.as_deref().unwrap();

    let four_info = X86PagingInfo {
        mode: X86PagingMode::FourLevel,
        cpu_la57: false,
        address_sizes: "48 bits physical, 48 bits virtual".to_owned(),
    };
    let five_info = X86PagingInfo {
        mode: X86PagingMode::FiveLevel,
        cpu_la57: true,
        address_sizes: "52 bits physical, 57 bits virtual".to_owned(),
    };

    // Build exact 4-level output (8,858 bytes).
    let four_out = arm_want
        .replace("last47_zero 0\n", "last47_zero -14\n")
        .replace("bit47_zero 0\n", "bit47_zero -14\n")
        .replace("bit48_zero 0\n", "bit48_zero -14\n");
    assert_eq!(four_out.len(), 8858);
    assert!(compare_x86_edges(four_out.as_bytes(), arm_want, &four_info, "6.12.115").is_ok());

    // Build exact 5-level output (25,236 bytes, matching run 51201729112) with non-UTF-8 payload.
    let mut payload = vec![0xffu8; 8192];
    payload[0] = b'o';
    payload[1] = b'k';
    let (arm_prefix, arm_rest) = arm_want.split_once("len_i64max -14\n").unwrap();
    let arm_suffix = arm_rest
        .strip_prefix("len_cross47 -14\nlen_cross48 -14\n")
        .unwrap();
    let mut five_out = Vec::with_capacity(25236);
    five_out.extend_from_slice(
        arm_prefix
            .replace("bit49_zero -14\n", "bit49_zero 0\n")
            .as_bytes(),
    );
    five_out.extend_from_slice(b"len_i64max -14\n");
    five_out.extend_from_slice(&payload);
    five_out.extend_from_slice(b"len_cross47 8192\n");
    five_out.extend_from_slice(&payload);
    five_out.extend_from_slice(b"len_cross48 8192\n");
    five_out.extend_from_slice(arm_suffix.as_bytes());
    assert_eq!(five_out.len(), 25236);
    assert!(compare_x86_edges(&five_out, arm_want, &five_info, "6.11.0-la57").is_ok());

    // Crossing the two expectations must fail with the first differing line, paging kind and kernel.
    let err_5_as_4 = compare_x86_edges(&five_out, arm_want, &four_info, "6.12.115").unwrap_err();
    assert!(err_5_as_4.contains("last47_zero"), "{err_5_as_4}");
    assert!(err_5_as_4.contains("4-level (2^47)"), "{err_5_as_4}");
    assert!(err_5_as_4.contains("6.12.115"), "{err_5_as_4}");

    let err_4_as_5 =
        compare_x86_edges(four_out.as_bytes(), arm_want, &five_info, "6.11.0-la57").unwrap_err();
    assert!(err_4_as_5.contains("last47_zero"), "{err_4_as_5}");
    assert!(err_4_as_5.contains("5-level (la57, 2^56)"), "{err_4_as_5}");
    assert!(err_4_as_5.contains("6.11.0-la57"), "{err_4_as_5}");

    // Non-UTF-8 bytes in `len_cross47` on a 4-level expectation must print the differing line, not panic.
    let bad_non_utf8 = four_out.replace("len_cross47 -14\n", "").into_bytes();
    let insert_at = bad_non_utf8
        .windows(b"len_cross48 -14\n".len())
        .position(|w| w == b"len_cross48 -14\n")
        .unwrap();
    let mut injected = bad_non_utf8[..insert_at].to_vec();
    injected.extend_from_slice(b"ok\xff\xfe");
    injected.extend_from_slice(b"len_cross47 8192\n");
    injected.extend_from_slice(&bad_non_utf8[insert_at..]);
    let err_utf8 = compare_x86_edges(&injected, arm_want, &four_info, "6.12.115").unwrap_err();
    assert!(err_utf8.contains("len_cross47 -14"), "{err_utf8}");
    assert!(err_utf8.contains("non-utf8"), "{err_utf8}");
    assert!(err_utf8.contains("4-level (2^47)"), "{err_utf8}");
    assert!(err_utf8.contains("6.12.115"), "{err_utf8}");

    // Wrong byte count on 5-level `len_cross47` must report the exact count.
    let mut short_five = Vec::with_capacity(five_out.len() - 1);
    let prefix_len = arm_prefix.len() + "len_i64max -14\n".len() - 2; // bit49_zero -14 -> 0
    short_five.extend_from_slice(&five_out[..prefix_len]);
    short_five.extend_from_slice(&payload[..8191]);
    short_five.extend_from_slice(&five_out[prefix_len + 8192..]);
    let err_short =
        compare_x86_edges(&short_five, arm_want, &five_info, "6.11.0-la57").unwrap_err();
    assert!(err_short.contains("8192"), "{err_short}");
    assert!(err_short.contains("8191"), "{err_short}");
    assert!(err_short.contains("5-level (la57, 2^56)"), "{err_short}");
    assert!(err_short.contains("6.11.0-la57"), "{err_short}");

    // Differing byte in `len_cross48` payload must be caught.
    let mut diff_second = five_out.clone();
    diff_second[prefix_len + 8192 + "len_cross47 8192\n".len() + 10] ^= 0x01;
    let err_diff2 =
        compare_x86_edges(&diff_second, arm_want, &five_info, "6.11.0-la57").unwrap_err();
    assert!(err_diff2.contains("byte 10"), "{err_diff2}");
}

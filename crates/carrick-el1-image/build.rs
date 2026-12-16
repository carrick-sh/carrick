#![cfg_attr(not(test), allow(clippy::expect_used, clippy::panic))]

mod frame_budget;
mod image_budget;

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

pub(crate) fn get_sysroot(cargo: &Path) -> Result<String, String> {
    // Cargo supplies its executable path. Query that toolchain's sibling
    // rustc, independently of PATH and any census compiler wrappers.
    let cargo_bin = cargo
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| format!("Cargo path {cargo:?} has no compiler directory"))?;
    let mut command = Command::new(cargo_bin.join("rustc"));
    let output = command
        .args(["--print", "sysroot"])
        .output()
        .map_err(|error| format!("failed to query compiler sysroot ({command:?}): {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "compiler sysroot query ({command:?}) failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let sysroot = String::from_utf8(output.stdout)
        .map_err(|error| format!("sysroot is not valid UTF-8: {error}"))?;
    let sysroot = sysroot.trim();
    if sysroot.is_empty() {
        return Err(format!(
            "compiler sysroot query ({command:?}) returned an empty path"
        ));
    }
    Ok(sysroot.to_owned())
}

/// The workspace profile for the nested image build (`Cargo.toml`): release
/// with one codegen unit per crate, which keeps the loaded image inside
/// `EL1_IMAGE_SIZE` (#691).
pub(crate) const EL1_PROFILE: &str = "el1-image";

/// Where the nested build leaves `carrick-el1` and its dep-info.
pub(crate) fn el1_artifact_dir(el1_target_dir: &Path) -> PathBuf {
    el1_target_dir
        .join("aarch64-unknown-none-softfloat")
        .join(EL1_PROFILE)
}

/// The nested `cargo build` of the `carrick-el1` image (owned by
/// `carrick-el1-linux`) for `aarch64-unknown-none-softfloat` under the
/// workspace `el1-image` profile, identical under every outer cargo command.
/// `cargo clippy` hands build scripts its `RUSTC_WORKSPACE_WRAPPER`
/// (clippy-driver), which compiles with MIR optimizations off: under clippy
/// the image grew by about 20 KB of its 70 KB headroom (#3013, the ARM half
/// of #3005). The image is an artifact, so it is built by rustc alone; its
/// sources are linted by `just clippy-linux`'s own
/// `aarch64-unknown-none-softfloat` pass.
pub(crate) fn nested_image_build(
    cargo: &Path,
    el1_target_dir: &Path,
    allocator_test_control: bool,
) -> Command {
    let mut command = Command::new(cargo);
    command
        .args([
            "build",
            "--locked",
            "-p",
            "carrick-el1-linux",
            "--target",
            "aarch64-unknown-none-softfloat",
            "--profile",
            EL1_PROFILE,
            "--config",
            "target.aarch64-unknown-none-softfloat.rustflags=[\"-C\",\"force-frame-pointers=yes\",\"-C\",\"target-feature=+lse\"]",
            "--target-dir",
        ])
        .arg(el1_target_dir);
    if allocator_test_control {
        command.args(["--features", "allocator-test-control"]);
    }
    // The outer build's jobserver, flags, compiler wrapper and release
    // debug-assertions override are not the image's (`[profile.el1-image]`
    // inherits `release`, and enabling debug assertions bloats the EL1 image
    // by ~95 KiB and splits its sccache key, #4173).
    command
        .env_remove("CARGO_MAKEFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_TARGET_AARCH64_UNKNOWN_NONE_SOFTFLOAT_RUSTFLAGS")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS");
    command
}

fn find_sysroot_tool(tool: &str, sysroot: &str, host: &str) -> PathBuf {
    let sysroot_path = Path::new(sysroot)
        .join("lib/rustlib")
        .join(host)
        .join("bin")
        .join(tool);
    if sysroot_path.exists() {
        return sysroot_path;
    }

    if Command::new(tool).arg("--version").output().is_ok() {
        return PathBuf::from(tool);
    }

    panic!(
        "{tool} not found in sysroot ({sysroot_path:?}) or on PATH.\n\
         Install the llvm-tools component with:\n    rustup component add llvm-tools-preview"
    );
}

/// Pin the frames that actually retain stack across owner entry and exit.
/// Tail-call wrappers do not stand in for their callee's budget.
fn check_process_exit_frames(disassembly: &str) {
    let budgets = [
        // Runtime table construction must stay in-place on the heap, never
        // materialize the pending-fork array on a 16 KiB EL1 stack.
        ("::PendingForkStorage::initialize::", 0x100, true),
        ("::ThreadLifecyclePage::initialize_at::", 0x100, false),
        ("::dispatch::dispatch_syscall::", 0x600, true),
        ("::aarch64_process::admit_entry_runtime::", 0x1200, true),
        ("::exit_with_status::", 0x600, true),
        ("::finish_exit::", 0x800, true),
        ("::aarch64_process::resume_selected::", 0xa00, true),
        (
            "::aarch64_process::drain_native_signal_ingress::",
            0xa00,
            true,
        ),
        ("::resume_checkpoint::", 0x400, true),
        (
            "::arm_signal::restore_live_arm_signal_frame::",
            0x1300,
            true,
        ),
        ("::arm_signal::deliver_on_user_return::", 0x1000, true),
        ("::arm_signal::setup_arm_signal_frame::", 0x400, true),
        ("::dispatch::arm_signal_user_return::", 0x1000, true),
        // The Linux codec wraps the neutral ARM backend (#690).
        (
            "LinuxAarch64Backend$u20$as$u20$carrick_personality_linux..signal..SignalBackend$GT$::restore_signal_frame::",
            0x1300,
            true,
        ),
    ];
    // The per-function ceiling (`Frames::check`: 3/16 of the stack) keeps
    // every frame narrower than the unmapped guard below each EL1 stack, so
    // no single frame can step over the guard without touching it (#369).
    const { assert!(carrick_el1_abi::EL1_STACK_SIZE * 3 / 16 <= carrick_el1_abi::EL1_STACK_GUARD_SIZE) };
    let frames = frame_budget::Frames::parse(disassembly).unwrap_or_else(|error| panic!("{error}"));
    // Charge the actual vector record as well as every retained Rust frame,
    // and refuse a park that runs the next thread on its own stack (#3093).
    let chains = frames.check(
        carrick_el1_abi::EL1_STACK_SIZE as usize,
        std::mem::size_of::<carrick_el1_abi::TrapFrame>(),
    );
    let switches = frame_budget::check_switch_venues(disassembly);
    let failures: Vec<&String> = [chains.as_ref().err(), switches.as_ref().err()]
        .into_iter()
        .flatten()
        .collect();
    if !failures.is_empty() {
        panic!(
            "{}",
            failures
                .iter()
                .map(|failure| failure.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    for line in chains.unwrap_or_default() {
        println!("cargo:warning={line}");
    }
    for (symbol, ceiling, required) in budgets {
        let frame = frames.maximum(symbol);
        assert!(!required || frame > 0, "missing EL1 exit frame {symbol}");
        assert!(
            frame <= ceiling,
            "EL1 exit frame {symbol}: {frame:#x} exceeds {ceiling:#x}"
        );
    }
}

/// The CEL1 header stores this same linker expression. The end symbol includes
/// trailing .bss and alignment that are absent from the flat file.
pub(crate) fn loaded_image_size(symbols: &str) -> Result<u64, String> {
    let address = |name: &str| -> Result<u64, String> {
        let line = symbols
            .lines()
            .find(|line| line.split_whitespace().next_back() == Some(name))
            .ok_or_else(|| format!("missing EL1 linker symbol {name}"))?;
        let value = line.split_whitespace().next().unwrap_or_default();
        u64::from_str_radix(value, 16)
            .map_err(|error| format!("invalid EL1 linker symbol {name}: {error}"))
    };
    let start = address("_image_start")?;
    let end = address("_image_end")?;
    end.checked_sub(start)
        .filter(|size| *size != 0)
        .ok_or_else(|| "invalid EL1 loaded image extent".to_owned())
}

fn check_no_fp_simd_instructions(
    llvm_objdump: &Path,
    elf_path: &Path,
) -> (u64, image_budget::SymbolCensus) {
    let output = Command::new(llvm_objdump)
        .arg("-d")
        .arg("--syms")
        .arg("--no-show-raw-insn")
        .arg("--demangle")
        .arg(elf_path)
        .output()
        .expect("failed to run llvm-objdump");
    if !output.status.success() {
        panic!(
            "llvm-objdump failed: {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let stdout = String::from_utf8(output.stdout).expect("disassembly not valid utf-8");

    check_process_exit_frames(&stdout);

    // The in-guest thread switch saves and restores the guest's FP/SIMD
    // state in exactly these two audited routines (`carrick-el1`
    // `sched.rs`); every other FP/SIMD instruction is a violation.
    const FPSIMD_SWITCH_ROUTINES: [&str; 2] =
        ["carrick_el1_fpsimd_save", "carrick_el1_fpsimd_load"];
    const LLSC_MNEMONICS: [&str; 16] = [
        "ldxr", "ldxrb", "ldxrh", "ldaxr", "ldaxrb", "ldaxrh", "ldxp", "ldaxp", "stxr", "stxrb",
        "stxrh", "stlxr", "stlxrb", "stlxrh", "stxp", "stlxp",
    ];
    let mut allowed_hits = [0usize; 2];
    let mut in_routine: Option<usize> = None;
    let mut violations = Vec::new();
    let mut llsc_violations = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        // A symbol header: `0000000000001234 <name>:`.
        if let Some(name) = trimmed
            .strip_suffix(">:")
            .and_then(|head| head.split_once(" <"))
            .map(|(_, name)| name)
        {
            in_routine = FPSIMD_SWITCH_ROUTINES.iter().position(|r| *r == name);
            continue;
        }
        let Some((addr, rest)) = trimmed.split_once(':') else {
            continue;
        };
        // In disassembly, instruction lines start with hex address: "<hex>:\t<instruction>"
        if u64::from_str_radix(addr.trim(), 16).is_err() {
            continue;
        }
        let rest = rest.trim();
        if rest.is_empty() {
            continue;
        }

        // Strip comments (// or ;)
        let code_part = if let Some((code, _)) = rest.split_once("//") {
            code.trim()
        } else if let Some((code, _)) = rest.split_once(';') {
            code.trim()
        } else {
            rest
        };

        let parts: Vec<&str> = code_part.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        let mnemonic = parts[0];
        if LLSC_MNEMONICS
            .iter()
            .any(|m| mnemonic.eq_ignore_ascii_case(m))
        {
            llsc_violations.push(line.to_string());
        }
        let operands = if parts.len() > 1 {
            code_part[mnemonic.len()..].trim()
        } else {
            ""
        };

        let mut is_violation = false;
        // Check for floating-point/SIMD mnemonics starting with 'f'
        // (AArch64 floating point instructions: fadd, fsub, fmul, fdiv, fmov, fcmp, fcvt*, etc.)
        if mnemonic.starts_with('f') {
            is_violation = true;
        }

        // Check for SIMD specific mnemonics
        let simd_mnemonics = [
            "tbl", "tbx", "dup", "ins", "smov", "umov", "ext", "zip1", "zip2", "uzp1", "uzp2",
            "trn1", "trn2", "addv", "saddv", "uaddv", "smaxv", "sminv", "umaxv", "uminv",
        ];
        if simd_mnemonics.contains(&mnemonic) {
            is_violation = true;
        }

        // Tokenize operands: split by commas, brackets, braces, whitespace
        for token in operands.split(|c: char| {
            c == ',' || c == '[' || c == ']' || c == '{' || c == '}' || c.is_whitespace()
        }) {
            let token = token.trim();
            if token.is_empty() || token.starts_with('#') || token.starts_with("0x") {
                continue;
            }
            // Strip vector element specs like .4s, .16b, [0]
            let reg_base = token.split('.').next().unwrap_or(token);
            let reg_base = reg_base.split('[').next().unwrap_or(reg_base);

            if reg_base.eq_ignore_ascii_case("fpcr") || reg_base.eq_ignore_ascii_case("fpsr") {
                is_violation = true;
                break;
            }

            // Check if reg_base is q0..q31, v0..v31, d0..d31, s0..s31, h0..h31, b0..b31
            if reg_base.len() >= 2 && reg_base.len() <= 3 {
                let first = reg_base.as_bytes()[0].to_ascii_lowercase();
                if matches!(first, b'q' | b'v' | b'd' | b's' | b'h' | b'b')
                    && let Ok(reg_num) = reg_base[1..].parse::<u32>()
                    && reg_num <= 31
                {
                    is_violation = true;
                    break;
                }
            }
        }

        if is_violation {
            match in_routine {
                Some(routine) => allowed_hits[routine] += 1,
                None => violations.push(line.to_string()),
            }
        }
    }
    // Both routines exist and move all 32 Q registers plus FPSR and FPCR.
    for (routine, hits) in FPSIMD_SWITCH_ROUTINES.iter().zip(allowed_hits) {
        if hits < 18 {
            panic!(
                "carrick-el1 image: FP/SIMD switch routine {routine} missing or incomplete \
                 ({hits} FP/SIMD instructions, expected 16 q-pair moves plus FPSR/FPCR)"
            );
        }
    }

    if !llsc_violations.is_empty() {
        panic!(
            "\n\n======================================================================\n\
             ERROR: LL/SC exclusive instructions detected in carrick-el1 image!\n\
             EL1 accesses host-shared ABI tables (ZoneTables, IPC, signal ingress)\n\
             that host threads mutate via raw AtomicU32/AtomicU64 outside soft-a64's\n\
             ExclusiveGranuleTable, so carrick-el1 must compile with ARMv8.1 +lse\n\
             and contain zero LDXR/STXR/LDXP/STXP instructions (#4168).\n\
             Violating instructions ({} found):\n  {}\n\
             ======================================================================\n\n",
            llsc_violations.len(),
            llsc_violations.join("\n  ")
        );
    }

    if !violations.is_empty() {
        panic!(
            "\n\n======================================================================\n\
             ERROR: FP/SIMD instructions detected in carrick-el1 image!\n\
             The EL1 vector hook does not save/restore FP/SIMD registers (q0-q31, FPCR, FPSR).\n\
             Any FP/SIMD use in EL1 outside the audited switch routines\n\
             (carrick_el1_fpsimd_save/_load) silently corrupts guest userspace registers.\n\
             Violating instructions ({} found):\n  {}\n\
             ======================================================================\n\n",
            violations.len(),
            violations.join("\n  ")
        );
    }
    let size = loaded_image_size(&stdout).unwrap_or_else(|error| panic!("{error}"));
    let census = image_budget::parse_objdump_symbol_census(&stdout);
    (size, census)
}

fn main() {
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR not set");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let host = std::env::var("HOST").expect("HOST not set");
    let sysroot = get_sysroot(Path::new(&cargo)).unwrap_or_else(|error| panic!("{error}"));

    // Verify that the aarch64-unknown-none-softfloat target is installed
    let target_dir = Path::new(&sysroot).join("lib/rustlib/aarch64-unknown-none-softfloat");
    if !target_dir.exists() {
        panic!(
            "\n\n======================================================================\n\
             ERROR: Target 'aarch64-unknown-none-softfloat' is required to build carrick-el1-image.\n\
             Compiler sysroot: {sysroot}\n\
             Install it with:\n\
                 rustup target add aarch64-unknown-none-softfloat\n\
             ======================================================================\n\n"
        );
    }

    let rust_objcopy = find_sysroot_tool("rust-objcopy", &sysroot, &host);
    let llvm_objdump = find_sysroot_tool("llvm-objdump", &sysroot, &host);

    let el1_target_dir = Path::new(&out_dir).join("el1-target");

    let status = nested_image_build(
        Path::new(&cargo),
        &el1_target_dir,
        std::env::var_os("CARGO_FEATURE_ALLOCATOR_TEST_CONTROL").is_some(),
    )
    .status()
    .expect("failed to invoke cargo build for carrick-el1");
    if !status.success() {
        panic!(
            "failed to build carrick-el1 for aarch64-unknown-none-softfloat (exit code: {status})"
        );
    }

    let el1_out_dir = el1_artifact_dir(&el1_target_dir);
    let elf_path = el1_out_dir.join("carrick-el1");
    let bin_path = Path::new(&out_dir).join("carrick-el1.bin");

    // Verify that no FP/SIMD instructions or register references exist in the ELF
    let (image_size, census) = check_no_fp_simd_instructions(&llvm_objdump, &elf_path);

    // Convert ELF executable to raw binary using rust-objcopy -O binary
    let mut objcopy_cmd = Command::new(&rust_objcopy);
    objcopy_cmd
        .arg("-O")
        .arg("binary")
        .arg(&elf_path)
        .arg(&bin_path);

    let objcopy_status = objcopy_cmd.status().expect("failed to run rust-objcopy");
    if !objcopy_status.success() {
        panic!("rust-objcopy failed (exit code: {objcopy_status})");
    }

    // Reuse the existing artifact inspection, with no additional host file
    // access. Hold the image to the ABI's capacity less the ring image
    // margin, under whichever feature set this build has (#3336).
    let fit = image_budget::fit(
        image_size,
        carrick_el1_abi::EL1_IMAGE_SIZE.raw(),
        image_budget::RING_IMAGE_MARGIN,
    )
    .unwrap_or_else(|error| panic!("EL1 image budget: {error}"));
    // Cargo warnings are visible in ordinary CI builds without `-vv`.
    println!(
        "cargo:warning=EL1 image budget: {} bytes loaded / {} bytes; {} bytes headroom (margin {})",
        fit.loaded,
        fit.capacity,
        fit.headroom,
        image_budget::RING_IMAGE_MARGIN
    );
    println!(
        "cargo:warning=EL1 image census: {} B ({} syms); btree {} B ({}), drop_in_place {} B ({}), fmt/Debug {} B ({})",
        census.total_bytes,
        census.symbol_count,
        census.btree_bytes,
        census.btree_count,
        census.drop_in_place_bytes,
        census.drop_in_place_count,
        census.fmt_bytes,
        census.fmt_count,
    );

    // Derive rerun-if-changed from the nested build's Makefile-style dep-info
    // (`carrick-el1.d`) so new workspace dependencies cannot be omitted by a
    // hand-written crate list, which would embed a stale ring image whose
    // object layout disagrees with the host. Emit every workspace source file
    // reported by rustc/Cargo, plus each closure crate's `Cargo.toml`, `src`
    // directory, and (when present) `build.rs` and `link.ld`, alongside
    // `frame_budget.rs`, `../carrick-el1-linux/link.ld`, and `../../Cargo.lock`.
    let depfile_path = el1_out_dir.join("carrick-el1.d");
    let depfile_text = read_depfile(&depfile_path).unwrap_or_else(|error| panic!("{error}"));
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("carrick-el1-image must reside under crates/ in the workspace");
    let watch_list = derive_watch_list(
        &depfile_text,
        manifest_dir,
        workspace_root,
        Path::new(&out_dir),
        Path::new(&sysroot),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    for path in watch_list {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

fn read_depfile(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("failed to read EL1 dep-info {}: {error}", path.display()))
}

fn is_windows_drive_prefix(token: &str, next: Option<char>) -> bool {
    token.len() == 1
        && token.as_bytes()[0].is_ascii_alphabetic()
        && matches!(next, Some('/' | '\\'))
}

/// Parse a Makefile-style `.d` dep-info file into its prerequisite paths.
///
/// Handles `\`-continued lines (`\\\n` and `\\\r\n`), `\ ` escaped spaces,
/// `\\` escaped backslashes, `\#` and `\:` escaped punctuation, `#` comment
/// lines, and phony target rules (`path/to/file.rs:`).
pub(crate) fn parse_depfile(text: &str) -> Vec<PathBuf> {
    let continued = text.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut prerequisites = Vec::new();
    for line in continued.lines() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        let mut in_prerequisites = false;
        let mut current = String::new();
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => match chars.peek().copied() {
                    Some(' ' | '\\' | '#' | ':') => {
                        if let Some(escaped) = chars.next() {
                            current.push(escaped);
                        }
                    }
                    _ => current.push('\\'),
                },
                ':' if !in_prerequisites
                    && !is_windows_drive_prefix(&current, chars.peek().copied()) =>
                {
                    current.clear();
                    in_prerequisites = true;
                }
                c if c.is_whitespace() => {
                    if !current.is_empty() {
                        let token = std::mem::take(&mut current);
                        if in_prerequisites {
                            prerequisites.push(PathBuf::from(token));
                        }
                    }
                }
                c => current.push(c),
            }
        }
        if in_prerequisites && !current.is_empty() {
            prerequisites.push(PathBuf::from(current));
        }
    }
    prerequisites
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn relative_path_from(base: &Path, target: &Path) -> PathBuf {
    let base_components: Vec<_> = base.components().collect();
    let target_components: Vec<_> = target.components().collect();
    let common = base_components
        .iter()
        .zip(&target_components)
        .take_while(|(left, right)| left == right)
        .count();
    let mut relative = PathBuf::new();
    for _ in common..base_components.len() {
        relative.push("..");
    }
    for component in &target_components[common..] {
        relative.push(component.as_os_str());
    }
    if relative.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        relative
    }
}

/// Derive the sorted, deduplicated `cargo:rerun-if-changed` watch list (relative
/// to `manifest_dir`) from the nested EL1 build's dep-info text.
pub(crate) fn derive_watch_list(
    depfile_text: &str,
    manifest_dir: &Path,
    workspace_root: &Path,
    out_dir: &Path,
    sysroot: &Path,
) -> Result<Vec<PathBuf>, String> {
    let raw_ws = lexical_normalize(workspace_root);
    let canon_ws = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| raw_ws.clone());
    let canon_manifest = manifest_dir
        .canonicalize()
        .unwrap_or_else(|_| lexical_normalize(manifest_dir));
    let raw_out = lexical_normalize(out_dir);
    let canon_out = out_dir.canonicalize().ok();
    let raw_sysroot = lexical_normalize(sysroot);
    let canon_sysroot = sysroot.canonicalize().ok();

    let is_excluded = |raw_candidate: &Path, resolved: &Path| -> bool {
        if raw_candidate.starts_with(&raw_out) || resolved.starts_with(&raw_out) {
            return true;
        }
        if let Some(ref out) = canon_out
            && (raw_candidate.starts_with(out) || resolved.starts_with(out))
        {
            return true;
        }
        if !raw_sysroot.as_os_str().is_empty()
            && (raw_candidate.starts_with(&raw_sysroot) || resolved.starts_with(&raw_sysroot))
        {
            return true;
        }
        if let Some(ref sr) = canon_sysroot
            && (raw_candidate.starts_with(sr) || resolved.starts_with(sr))
        {
            return true;
        }
        if let Ok(rel) = resolved.strip_prefix(&canon_ws) {
            let mut comps = rel.components();
            if let Some(Component::Normal(first)) = comps.next()
                && (first == "target" || first == ".cargo")
            {
                return true;
            }
        }
        false
    };

    let mut watched = BTreeSet::new();
    let mut crate_roots = BTreeSet::new();

    for prerequisite in parse_depfile(depfile_text) {
        let joined = if prerequisite.is_absolute() {
            prerequisite.clone()
        } else {
            canon_ws.join(&prerequisite)
        };
        let raw_candidate = lexical_normalize(&joined);
        let resolved = if let Ok(canon) = joined.canonicalize() {
            canon
        } else if let Ok(rel) = raw_candidate.strip_prefix(&raw_ws) {
            canon_ws.join(rel)
        } else {
            raw_candidate.clone()
        };

        if !resolved.starts_with(&canon_ws) || is_excluded(&raw_candidate, &resolved) {
            continue;
        }

        watched.insert(relative_path_from(&canon_manifest, &resolved));

        let mut cursor = resolved.parent();
        while let Some(dir) = cursor {
            if !dir.starts_with(&canon_ws) || dir == canon_ws {
                break;
            }
            if dir.join("Cargo.toml").is_file() {
                crate_roots.insert(dir.to_path_buf());
                break;
            }
            cursor = dir.parent();
        }
    }

    if crate_roots.is_empty() {
        return Err("EL1 dep-info named no workspace crates".to_owned());
    }

    for crate_root in &crate_roots {
        watched.insert(relative_path_from(
            &canon_manifest,
            &crate_root.join("Cargo.toml"),
        ));
        let src_dir = crate_root.join("src");
        if src_dir.is_dir() {
            watched.insert(relative_path_from(&canon_manifest, &src_dir));
        }
        for optional in ["build.rs", "link.ld"] {
            let path = crate_root.join(optional);
            if path.is_file() {
                watched.insert(relative_path_from(&canon_manifest, &path));
            }
        }
    }

    watched.insert(PathBuf::from("frame_budget.rs"));
    watched.insert(relative_path_from(
        &canon_manifest,
        &canon_ws.join("crates/carrick-el1-linux/link.ld"),
    ));
    watched.insert(relative_path_from(
        &canon_manifest,
        &canon_ws.join("Cargo.lock"),
    ));

    Ok(watched.into_iter().collect())
}

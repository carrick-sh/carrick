//! The committed ladder test programs and the `rustc` build that reproduces them.
//!
//! Each program is a single `#![no_std]` `#![no_main]` Rust file compiled by the pinned `rustc`
//! alone (no C, no assembler, no linker script).

use crate::toy::MAX_CODE;
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetArch {
    X86_64,
    Aarch64,
}

impl TargetArch {
    pub const ALL: [TargetArch; 2] = [TargetArch::X86_64, TargetArch::Aarch64];

    pub const fn name(self) -> &'static str {
        match self {
            TargetArch::X86_64 => "x86_64",
            TargetArch::Aarch64 => "aarch64",
        }
    }

    pub const fn triple(self) -> &'static str {
        match self {
            TargetArch::X86_64 => "x86_64-unknown-none",
            TargetArch::Aarch64 => "aarch64-unknown-none-softfloat",
        }
    }

    pub fn host() -> Option<TargetArch> {
        match std::env::consts::ARCH {
            "x86_64" => Some(TargetArch::X86_64),
            "aarch64" => Some(TargetArch::Aarch64),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgramKind {
    /// Static ELF64 Linux executable.
    Linux,
    /// Flat position-independent machine code for the toy personality (`<= 256` bytes).
    Toy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spec {
    pub name: &'static str,
    pub kind: ProgramKind,
}

pub const LINUX: &[Spec] = &[
    Spec {
        name: "hello",
        kind: ProgramKind::Linux,
    },
    Spec {
        name: "edges",
        kind: ProgramKind::Linux,
    },
    Spec {
        name: "fault",
        kind: ProgramKind::Linux,
    },
    Spec {
        name: "calls",
        kind: ProgramKind::Linux,
    },
    Spec {
        name: "lines",
        kind: ProgramKind::Linux,
    },
];

pub const TOY: &[Spec] = &[
    Spec {
        name: "toy_hello",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_token",
        kind: ProgramKind::Toy,
    },
];

/// Every committed program (`LINUX` followed by `TOY`).
pub fn all() -> impl Iterator<Item = &'static Spec> {
    LINUX.iter().chain(TOY)
}

#[derive(Debug)]
pub enum BuildError {
    Io(io::Error),
    Compile {
        program: &'static str,
        arch: TargetArch,
        stderr: String,
    },
    BadFlatCode {
        program: &'static str,
        arch: TargetArch,
        reason: String,
    },
}

impl From<io::Error> for BuildError {
    fn from(err: io::Error) -> Self {
        BuildError::Io(err)
    }
}

pub fn programs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("programs")
}

pub fn source_path(spec: &Spec) -> PathBuf {
    programs_dir().join(format!("{}.rs", spec.name))
}

pub fn committed_path(spec: &Spec, arch: TargetArch) -> PathBuf {
    let ext = match spec.kind {
        ProgramKind::Linux => "",
        ProgramKind::Toy => ".bin",
    };
    programs_dir().join(format!("{}.{}{}", spec.name, arch.name(), ext))
}

pub fn committed_bytes(spec: &Spec, arch: TargetArch) -> io::Result<Vec<u8>> {
    fs::read(committed_path(spec, arch))
}

/// Compiles `spec` for `arch` inside `work_dir` and returns the exact bytes that are committed.
///
/// The source is copied into `work_dir` and compiled by relative file name so no checkout path can
/// leak into panic location strings. Toy programs are linked flat with `--oformat=binary` at two
/// image bases to verify they are position-independent and fit in [`MAX_CODE`] bytes.
pub fn build(spec: &Spec, arch: TargetArch, work_dir: &Path) -> Result<Vec<u8>, BuildError> {
    let file_name = format!("{}.rs", spec.name);
    let src = source_path(spec);
    let local_src = work_dir.join(&file_name);
    fs::copy(&src, &local_src)?;

    match spec.kind {
        ProgramKind::Linux => compile(spec, arch, work_dir, &file_name, "0x400000", false),
        ProgramKind::Toy => {
            let at_4m = compile(spec, arch, work_dir, &file_name, "0x400000", true)?;
            if at_4m.len() > MAX_CODE {
                return Err(BuildError::BadFlatCode {
                    program: spec.name,
                    arch,
                    reason: format!("flat toy code is {} bytes (max {MAX_CODE})", at_4m.len()),
                });
            }
            let at_8m = compile(spec, arch, work_dir, &file_name, "0x800000", true)?;
            if at_4m != at_8m {
                return Err(BuildError::BadFlatCode {
                    program: spec.name,
                    arch,
                    reason: "toy code differs between image bases (not position-independent)"
                        .into(),
                });
            }
            Ok(at_4m)
        }
    }
}

const TOOLCHAIN_TOML: &str = include_str!("../../../rust-toolchain.toml");

fn parse_channel(toml: &str) -> Option<&str> {
    toml.lines().find_map(|line| {
        line.trim()
            .strip_prefix("channel")?
            .trim_start()
            .strip_prefix('=')?
            .trim()
            .strip_prefix('"')?
            .strip_suffix('"')
    })
}

fn pinned_channel() -> Option<&'static str> {
    parse_channel(TOOLCHAIN_TOML)
}

fn rustc_program() -> std::ffi::OsString {
    std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into())
}

fn rustc_command(rustc: &std::ffi::OsStr, work_dir: &Path) -> Command {
    let mut cmd = Command::new(rustc);
    cmd.current_dir(work_dir);
    if std::env::var_os("RUSTUP_TOOLCHAIN").is_none()
        && let Some(channel) = pinned_channel()
    {
        cmd.env("RUSTUP_TOOLCHAIN", channel);
    }
    cmd
}

fn format_rustc_version(
    rustc: &std::ffi::OsStr,
    version_line: &str,
    pinned: Option<&str>,
) -> String {
    let actual = version_line.split_whitespace().nth(1);
    match (actual, pinned) {
        (Some(actual), Some(pinned)) if actual != pinned => format!(
            "{} ({version_line}; NOT pinned {pinned} from rust-toolchain.toml)",
            Path::new(rustc).display()
        ),
        _ => format!("{} ({version_line})", Path::new(rustc).display()),
    }
}

/// Returns the `rustc` binary path and `--version` line observed inside `work_dir` using the same
/// command as [`build`], noting when it differs from the pinned `rust-toolchain.toml` channel.
pub fn rustc_version(work_dir: &Path) -> String {
    let rustc = rustc_program();
    rustc_version_with(&rustc, work_dir)
}

fn rustc_version_with(rustc: &std::ffi::OsStr, work_dir: &Path) -> String {
    match rustc_command(rustc, work_dir).arg("--version").output() {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout);
            format_rustc_version(rustc, line.trim(), pinned_channel())
        }
        Ok(out) => format!(
            "{} (exit {}, stderr: {})",
            Path::new(rustc).display(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(err) => format!("{} (failed to run: {err})", Path::new(rustc).display()),
    }
}

fn compile(
    spec: &Spec,
    arch: TargetArch,
    work_dir: &Path,
    file_name: &str,
    image_base: &str,
    flat: bool,
) -> Result<Vec<u8>, BuildError> {
    let rustc = rustc_program();
    let out_file = work_dir.join(format!("{}.{}.{image_base}.out", spec.name, arch.name()));
    let mut cmd = rustc_command(&rustc, work_dir);
    cmd.args([
        "--edition=2024",
        "--target",
        arch.triple(),
        "-C",
        "opt-level=s",
        "-C",
        "panic=abort",
        "-C",
        "relocation-model=static",
        "-C",
        "link-arg=-e_start",
        "-C",
    ]);
    cmd.arg(format!("link-arg=--image-base={image_base}"));
    if flat {
        // Without fat LTO and disabled unwind tables, x86-64 emits a stray CIE-only .eh_frame
        // before .text in `--oformat=binary` output.
        cmd.args([
            "-C",
            "force-unwind-tables=no",
            "-C",
            "lto=fat",
            "-C",
            "link-arg=--oformat=binary",
        ]);
    } else {
        cmd.args(["-C", "link-arg=--strip-all"]);
    }
    let output = cmd.arg(file_name).arg("-o").arg(&out_file).output()?;
    if !output.status.success() {
        return Err(BuildError::Compile {
            program: spec.name,
            arch,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(fs::read(&out_file)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn pinned_channel_matches_toolchain_file() {
        assert_eq!(pinned_channel(), Some("1.96.0"));
        assert_eq!(
            parse_channel("[toolchain]\nchannel = \"1.99.1\"\n"),
            Some("1.99.1")
        );
        assert_eq!(parse_channel("[toolchain]\n"), None);
    }

    #[test]
    fn version_line_flags_unpinned_compiler() {
        let rustc = OsStr::new("rustc");
        assert_eq!(
            format_rustc_version(rustc, "rustc 1.96.0 (abc 2026-01-01)", Some("1.96.0")),
            "rustc (rustc 1.96.0 (abc 2026-01-01))"
        );
        let wrong = format_rustc_version(rustc, "rustc 1.99.1 (def 2026-06-01)", Some("1.96.0"));
        assert!(wrong.contains("1.99.1"), "{wrong}");
        assert!(wrong.contains("NOT pinned 1.96.0"), "{wrong}");
    }

    #[cfg(unix)]
    #[test]
    fn rustc_version_runs_in_the_given_work_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("carrick-rustc-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let script = dir.join("fake-rustc");
        fs::write(
            &script,
            "#!/bin/sh\nprintf 'rustc 1.99.1 (cwd=%s toolchain=%s)\\n' \"$PWD\" \"${RUSTUP_TOOLCHAIN:-unset}\"\n",
        )
        .expect("write fake rustc");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
        let reported = rustc_version_with(script.as_os_str(), &dir);
        let dir_canon = fs::canonicalize(&dir).expect("canonicalize temp dir");
        let _ = fs::remove_dir_all(&dir);
        let dir_str = dir_canon.to_string_lossy();
        assert!(reported.contains(&format!("cwd={dir_str}")), "{reported}");
        assert!(reported.contains("NOT pinned 1.96.0"), "{reported}");
        if std::env::var_os("RUSTUP_TOOLCHAIN").is_none() {
            assert!(reported.contains("toolchain=1.96.0"), "{reported}");
        }
    }
}

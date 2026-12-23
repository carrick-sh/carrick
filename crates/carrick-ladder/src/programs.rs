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
        name: "limits",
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
    Spec {
        name: "touches",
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
    Spec {
        name: "toy_keeps",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_lost",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_undefined",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_calls",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_pages",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_endless",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_spins",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_passes",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_computes",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_meets",
        kind: ProgramKind::Toy,
    },
];

/// For Linux too, but what it does is for its arguments to say. So there is no record of it.
pub const ASKS: Spec = Spec {
    name: "asks",
    kind: ProgramKind::Linux,
};

/// Runs another one on real Linux and says how long that took: for `against-docker`.
pub const TIMES: Spec = Spec {
    name: "times",
    kind: ProgramKind::Linux,
};

/// Every committed program.
pub fn all() -> impl Iterator<Item = &'static Spec> {
    LINUX.iter().chain(TOY).chain([&ASKS, &TIMES])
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

fn rustc_command(
    rustc: &std::ffi::OsStr,
    work_dir: &Path,
    toolchain: Option<&std::ffi::OsStr>,
) -> Command {
    let mut cmd = Command::new(rustc);
    cmd.current_dir(work_dir);
    match toolchain.or_else(|| pinned_channel().map(std::ffi::OsStr::new)) {
        Some(channel) => {
            cmd.env("RUSTUP_TOOLCHAIN", channel);
        }
        None => {
            cmd.env_remove("RUSTUP_TOOLCHAIN");
        }
    }
    cmd
}

/// Returns the `rustc` binary path and `--version` line observed inside `work_dir` using the same
/// command as [`build`], noting when it differs from the pinned `rust-toolchain.toml` channel.
pub fn rustc_version(work_dir: &Path) -> String {
    let rustc = rustc_program();
    let toolchain = std::env::var_os("RUSTUP_TOOLCHAIN");
    rustc_version_in(&rustc, work_dir, toolchain.as_deref())
}

fn rustc_version_in(
    rustc: &std::ffi::OsStr,
    work_dir: &Path,
    toolchain: Option<&std::ffi::OsStr>,
) -> String {
    match rustc_command(rustc, work_dir, toolchain)
        .arg("--version")
        .output()
    {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            let line = text.trim();
            let actual = line.split_whitespace().nth(1);
            match (actual, pinned_channel()) {
                (Some(actual), Some(pinned)) if actual != pinned => format!(
                    "{} ({line}; NOT pinned {pinned} from rust-toolchain.toml)",
                    Path::new(rustc).display()
                ),
                _ => format!("{} ({line})", Path::new(rustc).display()),
            }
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
    let toolchain = std::env::var_os("RUSTUP_TOOLCHAIN");
    let out_file = work_dir.join(format!("{}.{}.{image_base}.out", spec.name, arch.name()));
    let mut cmd = rustc_command(&rustc, work_dir, toolchain.as_deref());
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
    fn rustc_version_uses_pinned_channel_in_temp_dir() {
        let dir = std::env::temp_dir().join(format!("carrick-rustc-dir-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        let reported = rustc_version_in(OsStr::new("rustc"), &dir, None);
        let _ = fs::remove_dir_all(&dir);
        let pinned = pinned_channel().expect("rust-toolchain.toml must pin a channel");
        assert!(
            reported.contains(&format!("rustc {pinned} ")) && !reported.contains("NOT pinned"),
            "{reported}"
        );
    }
}

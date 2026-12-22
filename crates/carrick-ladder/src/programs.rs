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

pub const ALL: &[Spec] = &[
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
    Spec {
        name: "toy_hello",
        kind: ProgramKind::Toy,
    },
    Spec {
        name: "toy_token",
        kind: ProgramKind::Toy,
    },
];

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
/// leak into panic location strings.
pub fn build(spec: &Spec, arch: TargetArch, work_dir: &Path) -> Result<Vec<u8>, BuildError> {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let file_name = format!("{}.rs", spec.name);
    let src = source_path(spec);
    let local_src = work_dir.join(&file_name);
    fs::copy(&src, &local_src)?;
    let out_file = work_dir.join(format!("{}.{}.elf", spec.name, arch.name()));
    let output = Command::new(rustc)
        .current_dir(work_dir)
        .args([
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
            "link-arg=--image-base=0x400000",
            "-C",
            "link-arg=--strip-all",
        ])
        .arg(&file_name)
        .arg("-o")
        .arg(&out_file)
        .output()?;
    if !output.status.success() {
        return Err(BuildError::Compile {
            program: spec.name,
            arch,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    let elf = fs::read(&out_file)?;
    match spec.kind {
        ProgramKind::Linux => Ok(elf),
        ProgramKind::Toy => extract_flat_code(&elf).map_err(|reason| BuildError::BadFlatCode {
            program: spec.name,
            arch,
            reason,
        }),
    }
}

/// Extracts the single executable `PT_LOAD` segment of a toy program ELF and checks it fits in
/// [`MAX_CODE`] bytes with entry point at its start.
pub fn extract_flat_code(elf: &[u8]) -> Result<Vec<u8>, String> {
    if elf.len() < 64 || &elf[..6] != b"\x7fELF\x02\x01" {
        return Err("not a 64-bit little-endian ELF".into());
    }
    let u16_at = |off: usize| -> Result<u16, String> {
        let bytes: [u8; 2] = elf
            .get(off..off + 2)
            .ok_or("truncated ELF header")?
            .try_into()
            .map_err(|_| "bad u16 slice")?;
        Ok(u16::from_le_bytes(bytes))
    };
    let u32_at = |off: usize| -> Result<u32, String> {
        let bytes: [u8; 4] = elf
            .get(off..off + 4)
            .ok_or("truncated ELF header")?
            .try_into()
            .map_err(|_| "bad u32 slice")?;
        Ok(u32::from_le_bytes(bytes))
    };
    let u64_at = |off: usize| -> Result<u64, String> {
        let bytes: [u8; 8] = elf
            .get(off..off + 8)
            .ok_or("truncated ELF header")?
            .try_into()
            .map_err(|_| "bad u64 slice")?;
        Ok(u64::from_le_bytes(bytes))
    };

    let entry = u64_at(24)?;
    let phoff = usize::try_from(u64_at(32)?).map_err(|_| "phoff overflow")?;
    let shoff = usize::try_from(u64_at(40)?).map_err(|_| "shoff overflow")?;
    let phentsize = usize::from(u16_at(54)?);
    let phnum = usize::from(u16_at(56)?);
    let shentsize = usize::from(u16_at(58)?);
    let shnum = usize::from(u16_at(60)?);
    if phentsize != 56 {
        return Err(format!("unexpected phentsize {phentsize}"));
    }

    // Reject dynamic or relocated executables so flat code stays position-independent.
    if shnum > 0 {
        if shentsize < 64 {
            return Err(format!("unexpected shentsize {shentsize}"));
        }
        for i in 0..shnum {
            let base = shoff
                .checked_add(i.checked_mul(shentsize).ok_or("shdr offset overflow")?)
                .ok_or("shdr offset overflow")?;
            let sh_type = u32_at(base + 4)?;
            if matches!(sh_type, 4 | 9 | 19) {
                return Err(format!(
                    "toy code is not position-independent (relocation section type {sh_type})"
                ));
            }
        }
    }

    let mut found: Option<Vec<u8>> = None;
    for i in 0..phnum {
        let base = phoff
            .checked_add(i.checked_mul(phentsize).ok_or("phdr offset overflow")?)
            .ok_or("phdr offset overflow")?;
        let p_type = u32_at(base)?;
        if matches!(p_type, 2 | 3) {
            return Err(format!(
                "toy code cannot be dynamic (program header type {p_type})"
            ));
        }
        let p_flags = u32_at(base + 4)?;
        if p_type != 1 || (p_flags & 1) == 0 {
            continue;
        }
        if found.is_some() {
            return Err("expected exactly one executable PT_LOAD segment".into());
        }
        let p_offset = usize::try_from(u64_at(base + 8)?).map_err(|_| "offset overflow")?;
        let p_vaddr = u64_at(base + 16)?;
        let p_filesz = usize::try_from(u64_at(base + 32)?).map_err(|_| "filesz overflow")?;
        let p_memsz = usize::try_from(u64_at(base + 40)?).map_err(|_| "memsz overflow")?;
        if p_vaddr != entry {
            return Err(format!(
                "entry {entry:#x} does not match segment start {p_vaddr:#x}"
            ));
        }
        if p_filesz != p_memsz {
            return Err("flat toy code cannot have BSS bytes".into());
        }
        if p_filesz > MAX_CODE {
            return Err(format!(
                "flat toy code is {p_filesz} bytes (max {MAX_CODE})"
            ));
        }
        let end = p_offset
            .checked_add(p_filesz)
            .ok_or("segment end overflow")?;
        let slice = elf.get(p_offset..end).ok_or("segment out of bounds")?;
        found = Some(slice.to_vec());
    }

    found.ok_or_else(|| "no executable PT_LOAD segment".into())
}

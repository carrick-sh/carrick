//! How much stack each function of a kernel takes for itself, as the compiler says. `scripts/lint.sh` asks for the kernel that ships
//! and stops at one that takes more than [`MOST`] (STACK). It asks for the tests' own kernel with the planted mistakes too, and there
//! [`MOST_WITH_MISTAKES`] is the limit.
//!
//! The compiler writes these numbers into the file if it's told to, with `-Z emit-stack-sizes`. It isn't said to be stable, so our
//! compiler wants `RUSTC_BOOTSTRAP` for it. So a kernel is built for this alone, with the same code in it, and nobody runs that one. It
//! goes into a folder of its own.
//!
//! What this doesn't see: how the calls add up, which the idle check measures. And the few functions that come with Rust ready
//! made, such as those that write numbers, because nobody asked for their sizes when they were built.
pub mod mistakes;
pub mod objects;
pub mod pointers;
pub mod ways;

use carrick_bare::target_dir;
use carrick_elf::{Address, Elf, FileOffset, Machine};
use carrick_wire::{Cursor, index, record, wrong};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File},
    iter,
    process::Command,
};

/// So many bytes may a function of the kernel have for itself: an eighth of the 12 KiB that a thread may use.
///
/// `large-frames` says which one is the largest now, and how large. A thread's own calls add up, and what runs only at the start has the first stack
/// of its CPU for itself. On 2026-12-25 the deepest that a thread went was 8,520 bytes, on arm64. If one more frame of this size came just there, it would still be under the
/// 10 KiB at which a test is red. Two functions had more, and each kept the vector state twice or three times. They have it once now.
pub const MOST: u64 = 1_536;
/// The same for the kernel that finds the planted mistakes, for both CPUs. It is the largest frame that was there when this limit came, and it
/// only shrinks.
///
/// The two builds differ. Each planted mistake is a question in the code, and each place where a test may stumble is one more. So a function
/// is longer there, and the optimizer decides anew what it puts into whom. What is a small frame in the kernel that ships may be one of 2,032
/// bytes here: a fork had that on 2026-12-29, and was 10,448 bytes deep on a Mac, where a test is red at 10,240. The lint had only
/// looked at the kernel that ships, and saw nothing.
pub const MOST_WITH_MISTAKES: u64 = 1_680;
/// The toy has it to go through a whole stack at once, for `stacks.rs`.
const ON_PURPOSE: &str = "carrick_toy::go_down_at_once";

/// For which CPU a kernel is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Cpu {
    pub name: &'static str,
    pub machine: Machine,
    target: &'static str,
    /// What `.cargo/config.toml` says for it. It doesn't count beside what stands in the environment.
    flags: &'static str,
}
pub const CPUS: [Cpu; 2] = [
    Cpu {
        name: "x86-64",
        machine: Machine::X86_64,
        target: "x86_64-unknown-none",
        flags: "-C force-unwind-tables=yes ",
    },
    Cpu {
        name: "arm64",
        machine: Machine::AARCH64,
        target: "aarch64-unknown-none-softfloat",
        flags: "-C target-feature=+lse -C force-unwind-tables=yes ",
    },
];

/// How a kernel is built.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Build {
    /// As it ships, for both CPUs.
    Ships,
    /// As the tests have it that find the planted mistakes, for both CPUs. Its frames are the larger ones.
    WithMistakes,
}
impl Build {
    fn cpus(self) -> &'static [Cpu] {
        &CPUS
    }
    fn profile(self) -> &'static str {
        match self {
            Build::Ships => "release",
            Build::WithMistakes => "checked",
        }
    }
    fn flags(self) -> &'static str {
        match self {
            Build::Ships => "",
            Build::WithMistakes => "--cfg carrick_planted ",
        }
    }
    /// So many bytes may a function have for itself.
    pub fn most(self) -> u64 {
        match self {
            Build::Ships => MOST,
            Build::WithMistakes => MOST_WITH_MISTAKES,
        }
    }
    /// Those that take too much.
    pub fn too_large(self, frames: &[Frame]) -> impl Iterator<Item = &Frame> {
        let most = if wrong!(AnyFrameWillDo) {
            u64::MAX
        } else {
            self.most()
        };
        self.that_count(frames)
            .filter(move |frame| frame.bytes > most)
    }
    /// All but the one that is so large on purpose.
    pub fn that_count(self, frames: &[Frame]) -> impl Iterator<Item = &Frame> {
        frames
            .iter()
            .filter(move |frame| self == Build::Ships || frame.name != ON_PURPOSE)
    }
}

/// Flags shared with `objects::measure` so both tools reuse the compiled dependency crates in `target/frames`.
pub(crate) const LEGACY_NAMES: &str = "-Z unstable-options -C symbol-mangling-version=legacy";

/// Builds one of `package`'s kernels like this, with these sizes in it.
pub fn build(how: Build, package: &str, program: &str) -> Result<Vec<(Cpu, Vec<u8>)>, String> {
    let asks = env::current_exe().map_err(|why| format!("this program has no name: {why}"))?;
    let into = target_dir(&asks).join("frames");
    // On a Mac, Cargo takes a finished file away for a moment, even if nothing is new. So one at a time, from the build to the read, as in
    // `build_kernel_as`.
    let turn = fs::create_dir_all(&into)
        .and_then(|()| File::create(into.join("kernel.lock")))
        .and_then(|file| file.lock().map(|()| file));
    let _turn = turn.map_err(|why| format!("no turn in {}: {why}", into.display()))?;
    let mut cargo = Command::new(env!("CARGO"));
    cargo
        .args(["build", "--locked", "--profile", how.profile()])
        .args(["--package", package, "--bin", program])
        .arg("--target-dir")
        .arg(&into)
        // It would count before the two below.
        .env_remove("RUSTFLAGS")
        .env("RUSTC_WORKSPACE_WRAPPER", "")
        .env("RUSTC_BOOTSTRAP", "1");
    for cpu in how.cpus() {
        let target = cpu.target.to_uppercase().replace('-', "_");
        // The older way to write a function's name can be read as it is, and has no types in it.
        let flags = [cpu.flags, how.flags(), "-Z emit-stack-sizes ", LEGACY_NAMES].concat();
        cargo
            .args(["--target", cpu.target])
            .env(format!("CARGO_TARGET_{target}_RUSTFLAGS"), flags);
    }
    let done = cargo
        .status()
        .map_err(|why| format!("cargo doesn't run: {why}"))?;
    if !done.success() {
        return Err(format!("{program} can't be built"));
    }
    let files = how.cpus().iter().map(|cpu| {
        let path = into.join(cpu.target).join(how.profile()).join(program);
        let file = fs::read(&path).map_err(|why| format!("no {}: {why}", path.display()))?;
        Ok((*cpu, file))
    });
    files.collect()
}

record! {
    /// A section header.
    struct Section {
        name: u32,
        kind: u32,
        flags: u64,
        address: Address,
        offset: FileOffset,
        len: u64,
        link: u32,
        info: u32,
        align: u64,
        each: u64,
    }
    struct Symbol {
        name: u32,
        info: u8,
        other: u8,
        section: u16,
        address: Address,
        len: u64,
    }
}
impl Symbol {
    fn is_function(&self) -> bool {
        self.info & 0xf == 2
    }
}
/// A function, and what it takes for itself.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Frame {
    pub bytes: u64,
    pub name: String,
}

/// All functions of this kernel that have a size, the largest first. If one of ours has none, nobody knows how large it is, and that's an
/// error.
pub fn frames(file: &[u8], cpu: Cpu) -> Result<Vec<Frame>, String> {
    let elf = Elf::parse(file, cpu.machine).map_err(|why| format!("no kernel: {why:?}"))?;
    let sections = Sections::of(file, &elf).ok_or("its sections aren't all there")?;
    let names = sections.names().ok_or("its functions have no names")?;
    let sizes = sections.sizes().ok_or("its list of sizes is cut off")?;
    let without = names
        .iter()
        .find(|(at, name)| name.contains("carrick_") && !sizes.contains_key(at));
    if let Some((_, name)) = without
        && !wrong!(ASizeMayBeMissing)
    {
        return Err(format!("nobody knows how large {name} is"));
    }
    let frames = sizes.into_iter().map(|(at, bytes)| {
        let name = names.get(&at).cloned();
        let name = name.unwrap_or_else(|| format!("a function at {at:#x}"));
        Frame { bytes, name }
    });
    let mut frames: Vec<_> = frames.collect();
    frames.sort_unstable_by(|a, b| b.cmp(a));
    Ok(frames)
}

struct Sections<'a> {
    file: &'a [u8],
    all: Vec<Section>,
    /// The one with the names of the sections.
    names: usize,
}
impl<'a> Sections<'a> {
    fn of(file: &'a [u8], elf: &Elf<'a>) -> Option<Sections<'a>> {
        let header = elf.header();
        let mut left = Cursor::starting(file, index(header.sections.0))?;
        let all = (0..header.section_count).map(|_| left.take());
        Some(Sections {
            file,
            all: all.collect::<Option<_>>()?,
            names: header.section_names.into(),
        })
    }
    fn contents(&self, of: &Section) -> Option<Cursor<'a>> {
        let mut at = Cursor::starting(self.file, index(of.offset.0))?;
        Some(Cursor::new(at.bytes(index(of.len))?))
    }
    /// The text that begins there in this section.
    fn text(&self, of: usize, at: u32) -> Option<&'a str> {
        let all = self.contents(self.all.get(of)?)?.rest();
        let text = Cursor::starting(all, index(at.into()))?.text()?;
        text.to_str().ok()
    }
    /// The one with this name, if there is one.
    fn named(&self, name: &str) -> Option<&Section> {
        let mut all = self.all.iter();
        all.find(|section| self.text(self.names, section.name) == Some(name))
    }
    /// Each function's, by its address.
    fn names(&self) -> Option<BTreeMap<u64, String>> {
        let named = self.functions()?.into_iter();
        Some(named.map(|(name, its)| (its.address.0, name)).collect())
    }
    /// Each function with its name.
    fn functions(&self) -> Option<Vec<(String, Symbol)>> {
        let table = self.named(".symtab")?;
        let mut left = self.contents(table)?;
        let symbols = iter::from_fn(|| left.take::<Symbol>());
        let functions = symbols.filter(Symbol::is_function).map(|symbol| {
            let name = self.text(table.link.try_into().ok()?, symbol.name)?;
            Some((plain(name), symbol))
        });
        functions.collect()
    }
    /// Each function's, by its address. A file that has none has no such section.
    fn sizes(&self) -> Option<BTreeMap<u64, u64>> {
        let Some(section) = self.named(".stack_sizes") else {
            return Some(BTreeMap::new());
        };
        let mut left = self.contents(section)?;
        let mut all = BTreeMap::new();
        while !left.is_empty() {
            let at = left.take::<u64>()?;
            all.insert(at, size(&mut left)?);
        }
        Some(all)
    }
}
/// A number in as few bytes as it needs, seven bits in each, and the lowest first (LEB128).
fn size(left: &mut Cursor<'_>) -> Option<u64> {
    let mut size = 0;
    for shift in (0..u64::BITS).step_by(7) {
        let byte = left.take::<u8>()?;
        size |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Some(size);
        }
    }
    None
}
/// `_ZN14carrick_kernel6thread15Copied$LT$S$GT$3new17h…E` as `carrick_kernel::thread::Copied<S>::new`. Any other name stays as it is.
fn plain(name: &str) -> String {
    let parts = || {
        let mut left = name.strip_prefix("_ZN")?;
        let mut parts = Vec::new();
        while !left.starts_with('E') {
            let digits = left.find(|c: char| !c.is_ascii_digit())?;
            let (len, rest) = left.split_at_checked(digits)?;
            let (part, rest) = rest.split_at_checked(len.parse().ok()?)?;
            parts.push(part);
            left = rest;
        }
        // The last one is only a number that makes the name one of a kind.
        parts.pop();
        Some(parts.join("::"))
    };
    let Some(parts) = parts() else {
        return name.into();
    };
    const SIGNS: [(&str, &str); 13] = [
        ("_$", "$"),
        ("$LT$", "<"),
        ("$GT$", ">"),
        ("$LP$", "("),
        ("$RP$", ")"),
        ("$RF$", "&"),
        ("$BP$", "*"),
        ("$C$", ","),
        ("$u20$", " "),
        ("$u7b$", "{"),
        ("$u7d$", "}"),
        ("$u27$", "'"),
        ("..", "::"),
    ];
    let mut plain = parts;
    for (sign, means) in SIGNS {
        plain = plain.replace(sign, means)
    }
    plain
}

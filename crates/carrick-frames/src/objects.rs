//! Checks the heap block of every type that a kernel takes from a pool or a list, as `rustc -Z print-type-sizes` reports it.
//!
//! No type list is maintained by hand: every monomorphized `carrick_mem::ref_::Inner<T>`, `carrick_mem::collections::Own<T, S>`,
//! `carrick_mem::collections::Pinned<T, S>`, and `carrick_sync::list::Place<...>` in the compiled kernel is discovered directly
//! from the compiler's output.
use crate::{Build, Cpu, LEGACY_NAMES};
use carrick_bare::target_dir;
use carrick_elf::Machine;
use carrick_wire::wrong;
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File},
    path::Path,
    process::Command,
};

/// Matches `carrick-mem/src/heap.rs`: 64, 128, 256, 512, 1024, 2048, 4096 bytes.
pub const SMALLEST_BLOCK: u64 = 64;
pub const PAGE: u64 = 4_096;

/// Size and alignment of a monomorphized Rust type, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeLayout {
    pub bytes: u64,
    pub align: u64,
}

/// How the kernel allocates this type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// `Pool::listed` / `Pool::of_memory` allocates `carrick_mem::ref_::Listed<T>` (`Links` + `Inner<T>`).
    Listed,
    /// `Pool::new` allocates `carrick_mem::ref_::Inner<T>` from the slab heap.
    Pool,
    /// `Own<T, S>` allocates `T` from the slab heap.
    Own,
    /// `Pinned<T, S>` packs `PAGE / size_of::<T>()` items per page.
    Pinned,
    /// `carrick_sync::list::Place<...>` is a place in a queue or gate.
    Place,
}

impl Kind {
    pub const ALL: [Kind; 5] = [
        Kind::Listed,
        Kind::Pool,
        Kind::Own,
        Kind::Pinned,
        Kind::Place,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Kind::Listed => "listed",
            Kind::Pool => "pool",
            Kind::Own => "own",
            Kind::Pinned => "pinned",
            Kind::Place => "place",
        }
    }
}

/// One pooled or listed object type discovered from `rustc -Z print-type-sizes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectSize {
    pub kind: Kind,
    /// Full monomorphized type name (inner `T` for `Pool`/`Own`/`Pinned`, `Place<...>` for `Place`).
    pub name: String,
    pub bytes: u64,
    pub align: u64,
    /// Slab block size (`64..=4096`) for `Pool`/`Own`/`Place`, or `PAGE / (PAGE / bytes)` for `Pinned`.
    pub block: u64,
    /// Bytes remaining before this type spills into the next block (or loses a slot per page for `Pinned`).
    pub left: u64,
}

/// Heap block size in bytes for a slab-allocated type (`carrick-mem/src/heap.rs`).
pub fn heap_block(bytes: u64, align: u64) -> u64 {
    let need = bytes.max(align);
    if need <= SMALLEST_BLOCK {
        SMALLEST_BLOCK
    } else {
        need.next_power_of_two()
    }
}

/// A short list of hot kernel objects whose heap block must not grow silently.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guard {
    pub kind: Kind,
    /// Substring matched against the type's name (e.g. `carrick_kernel::stream::Channel<`).
    pub needle: &'static str,
    /// Maximum allowed heap block in bytes on x86-64 (shipped and planted).
    pub max_x86: u64,
    /// Maximum allowed heap block in bytes on arm64 (shipped and planted).
    pub max_arm64: u64,
}

impl Guard {
    pub fn max_for(self, cpu: Cpu) -> u64 {
        if cpu.machine == Machine::X86_64 {
            self.max_x86
        } else {
            self.max_arm64
        }
    }
}

/// Short guarded list: streams, threads, processes, and places in a queue.
pub const GUARDED: &[Guard] = &[
    Guard {
        kind: Kind::Listed,
        needle: "carrick_kernel::stream::Channel<",
        max_x86: 512,
        max_arm64: 512,
    },
    Guard {
        kind: Kind::Listed,
        needle: "carrick_kernel::Thread<",
        max_x86: 1_024,
        max_arm64: 2_048,
    },
    Guard {
        kind: Kind::Pool,
        needle: "carrick_guest_linux::linux::LinuxThread<",
        max_x86: 512,
        max_arm64: 512,
    },
    Guard {
        kind: Kind::Listed,
        needle: "carrick_kernel::Process<",
        max_x86: 512,
        max_arm64: 512,
    },
    Guard {
        kind: Kind::Pool,
        needle: "carrick_guest_linux::linux::LinuxProcess<",
        max_x86: 512,
        max_arm64: 512,
    },
    Guard {
        kind: Kind::Pool,
        needle: "carrick_guest_linux::family::Member<",
        max_x86: 1_024,
        max_arm64: 1_024,
    },
    Guard {
        kind: Kind::Place,
        needle: "carrick_sync::list::Place<",
        max_x86: 256,
        max_arm64: 256,
    },
];

/// A violation of [`GUARDED`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    /// A guarded object grew into a larger block than allowed.
    TooLarge {
        needle: &'static str,
        name: String,
        bytes: u64,
        block: u64,
        max_block: u64,
    },
    /// A guarded pattern matched no type in the compiled kernel (likely renamed).
    Missing { needle: &'static str },
}

/// Parses `rustc -Z print-type-sizes` stdout into a map of `type_name -> TypeLayout`.
pub fn parse_type_sizes(stdout: &str) -> BTreeMap<String, TypeLayout> {
    let mut out = BTreeMap::new();
    for line in stdout.lines() {
        let Some(rest) = line.strip_prefix("print-type-size type: `") else {
            continue;
        };
        let Some((name, tail)) = rest.rsplit_once("`: ") else {
            continue;
        };
        let Some((bytes_str, align_tail)) = tail.split_once(" bytes, alignment: ") else {
            continue;
        };
        let Some(align_str) = align_tail.strip_suffix(" bytes") else {
            continue;
        };
        let (Ok(bytes), Ok(align)) = (bytes_str.parse::<u64>(), align_str.parse::<u64>()) else {
            continue;
        };
        out.insert(name.to_owned(), TypeLayout { bytes, align });
    }
    out
}

/// Splits the top-level comma-separated generic arguments inside `args`, respecting nested `<...>` and `(...)`.
fn split_generic_args(args: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in args.char_indices() {
        match ch {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(args[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    let last = args[start..].trim();
    if !last.is_empty() {
        parts.push(last);
    }
    parts
}

fn unwrap_generic<'a>(name: &'a str, prefix: &str) -> Option<&'a str> {
    name.strip_prefix(prefix)?.strip_suffix('>')
}

/// Extracts every pooled/listed object type from the parsed `-Z print-type-sizes` map, sorted largest-first.
pub fn extract_objects(types: &BTreeMap<String, TypeLayout>) -> Result<Vec<ObjectSize>, String> {
    let mut seen = BTreeMap::<(Kind, String), ObjectSize>::new();

    for (name, &layout) in types {
        if let Some(inner) = unwrap_generic(name, "carrick_mem::ref_::Listed<") {
            let block = heap_block(layout.bytes, layout.align);
            let left = block.saturating_sub(layout.bytes);
            seen.insert(
                (Kind::Listed, inner.to_owned()),
                ObjectSize {
                    kind: Kind::Listed,
                    name: inner.to_owned(),
                    bytes: layout.bytes,
                    align: layout.align,
                    block,
                    left,
                },
            );
        } else if let Some(inner) = unwrap_generic(name, "carrick_mem::ref_::Inner<") {
            let block = heap_block(layout.bytes, layout.align);
            let left = block.saturating_sub(layout.bytes);
            seen.insert(
                (Kind::Pool, inner.to_owned()),
                ObjectSize {
                    kind: Kind::Pool,
                    name: inner.to_owned(),
                    bytes: layout.bytes,
                    align: layout.align,
                    block,
                    left,
                },
            );
        } else if let Some(args) = unwrap_generic(name, "carrick_mem::collections::Own<") {
            if let Some(&first) = split_generic_args(args).first()
                && let Some(&t_layout) = types.get(first)
            {
                let block = heap_block(t_layout.bytes, t_layout.align);
                let left = block.saturating_sub(t_layout.bytes);
                seen.insert(
                    (Kind::Own, first.to_owned()),
                    ObjectSize {
                        kind: Kind::Own,
                        name: first.to_owned(),
                        bytes: t_layout.bytes,
                        align: t_layout.align,
                        block,
                        left,
                    },
                );
            }
        } else if let Some(args) = unwrap_generic(name, "carrick_mem::collections::Pinned<") {
            if let Some(&first) = split_generic_args(args).first()
                && let Some(&t_layout) = types.get(first)
                && t_layout.bytes > 0
            {
                let per_page = PAGE / t_layout.bytes;
                let slot = PAGE.checked_div(per_page).unwrap_or(t_layout.bytes);
                let left = slot.saturating_sub(t_layout.bytes);
                seen.insert(
                    (Kind::Pinned, first.to_owned()),
                    ObjectSize {
                        kind: Kind::Pinned,
                        name: first.to_owned(),
                        bytes: t_layout.bytes,
                        align: t_layout.align,
                        block: slot,
                        left,
                    },
                );
            }
        } else if name.starts_with("carrick_sync::list::Place<") {
            let block = heap_block(layout.bytes, layout.align);
            let left = block.saturating_sub(layout.bytes);
            seen.insert(
                (Kind::Place, name.clone()),
                ObjectSize {
                    kind: Kind::Place,
                    name: name.clone(),
                    bytes: layout.bytes,
                    align: layout.align,
                    block,
                    left,
                },
            );
        }
    }

    // Any type T that lives in a listed pool (`Listed<T> = Links + Inner<T>`) also causes rustc
    // to emit `Inner<T>`. Drop the smaller `Pool` duplicate so the table shows the real allocation.
    let listed_names: Vec<String> = seen
        .keys()
        .filter(|(k, _)| *k == Kind::Listed)
        .map(|(_, n)| n.clone())
        .collect();
    for name in listed_names {
        seen.remove(&(Kind::Pool, name));
    }

    if !wrong!(ObjectSizesMayBeMissing) {
        if seen.is_empty() {
            return Err("missing: rustc printed no pooled or listed object sizes".to_owned());
        }
        for kind in Kind::ALL {
            if !seen.keys().any(|(k, _)| *k == kind) {
                return Err(format!(
                    "missing: rustc printed no wrapper of kind `{}` (renamed type?)",
                    kind.label()
                ));
            }
        }
    }

    let mut items: Vec<_> = seen.into_values().collect();
    items.sort_by(|a, b| {
        b.block
            .cmp(&a.block)
            .then_with(|| b.bytes.cmp(&a.bytes))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(items)
}

/// Checks `objects` against `guards` for `cpu`, returning every violation.
pub fn check_guards(objects: &[ObjectSize], guards: &[Guard], cpu: Cpu) -> Vec<Violation> {
    if wrong!(AnyObjectBlockWillDo) {
        return Vec::new();
    }
    let mut violations = Vec::new();
    for guard in guards {
        let max_block = guard.max_for(cpu);
        let mut matched = false;
        for obj in objects {
            if obj.kind == guard.kind && obj.name.contains(guard.needle) {
                matched = true;
                if obj.block > max_block {
                    violations.push(Violation::TooLarge {
                        needle: guard.needle,
                        name: obj.name.clone(),
                        bytes: obj.bytes,
                        block: obj.block,
                        max_block,
                    });
                }
            }
        }
        if !matched {
            violations.push(Violation::Missing {
                needle: guard.needle,
            });
        }
    }
    violations
}

/// Removes only the final binary artifact so `cargo rustc` always re-runs `rustc` on the binary crate
/// and emits fresh `-Z print-type-sizes` output while reusing cached rlib dependencies.
fn remove_binary_artifacts(into: &Path, cpu: Cpu, profile: &str, program: &str) {
    let dir = into.join(cpu.target).join(profile);
    drop(fs::remove_file(dir.join(program)));
    let stem = program.replace('-', "_");
    let deps = dir.join("deps");
    if let Ok(entries) = fs::read_dir(&deps) {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            if name.starts_with(&format!("{stem}-")) {
                drop(fs::remove_file(entry.path()));
            }
        }
    }
}

/// Builds `package`'s `program` for both CPUs under `how` and collects every pooled/listed object size.
/// Shares `target/frames` and the dependency RUSTFLAGS of [`crate::build`] so running after `large-frames`
/// reuses all compiled dependency crates and only re-runs `rustc` on the final kernel binary.
pub fn measure(
    how: Build,
    package: &str,
    program: &str,
) -> Result<Vec<(Cpu, Vec<ObjectSize>)>, String> {
    let asks = env::current_exe().map_err(|why| format!("this program has no name: {why}"))?;
    let into = target_dir(&asks).join("frames");
    let turn = fs::create_dir_all(&into)
        .and_then(|()| File::create(into.join("kernel.lock")))
        .and_then(|file| file.lock().map(|()| file));
    let _turn = turn.map_err(|why| format!("no turn in {}: {why}", into.display()))?;

    let mut results = Vec::new();
    for &cpu in how.cpus() {
        remove_binary_artifacts(&into, cpu, how.profile(), program);
        let target_env = cpu.target.to_uppercase().replace('-', "_");
        let flags = [cpu.flags, how.flags(), "-Z emit-stack-sizes ", LEGACY_NAMES].concat();
        let output = Command::new(env!("CARGO"))
            .args(["rustc", "--locked", "--profile", how.profile()])
            .args(["--package", package, "--bin", program])
            .args(["--target", cpu.target])
            .arg("--target-dir")
            .arg(&into)
            .args(["--", "-Z", "print-type-sizes"])
            .env_remove("RUSTFLAGS")
            .env("RUSTC_WORKSPACE_WRAPPER", "")
            .env("RUSTC_BOOTSTRAP", "1")
            .env(format!("CARGO_TARGET_{target_env}_RUSTFLAGS"), flags)
            .output()
            .map_err(|why| format!("cargo doesn't run: {why}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "{program} ({}) can't be built:\n{stderr}",
                cpu.name
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let types = parse_type_sizes(&stdout);
        let objects = extract_objects(&types)?;
        results.push((cpu, objects));
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CPUS;

    const SAMPLE: &str = "\
print-type-size type: `carrick_mem::ref_::Listed<carrick_kernel::stream::Channel<Fake>>`: 512 bytes, alignment: 8 bytes
print-type-size type: `carrick_mem::ref_::Inner<carrick_kernel::stream::Channel<Fake>>`: 488 bytes, alignment: 8 bytes
print-type-size type: `carrick_mem::ref_::Inner<carrick_kernel::Thread<Fake>>`: 928 bytes, alignment: 8 bytes
print-type-size type: `carrick_mem::collections::Own<carrick_mem::collections::rows::Place<u32, u64, Fake>, Fake>`: 8 bytes, alignment: 8 bytes
print-type-size type: `carrick_mem::collections::rows::Place<u32, u64, Fake>`: 112 bytes, alignment: 8 bytes
print-type-size type: `carrick_mem::collections::Pinned<carrick_mem::object::Entry, Fake>`: 24 bytes, alignment: 8 bytes
print-type-size type: `carrick_mem::object::Entry`: 64 bytes, alignment: 8 bytes
print-type-size type: `carrick_sync::list::Place<carrick_kernel::host::Commands, Rank<60>, Fake>`: 80 bytes, alignment: 8 bytes
";

    /// No mistake: parsing and deduplication of sample `-Z print-type-sizes` output; `AnyObjectBlockWillDo` and `ObjectSizesMayBeMissing` cover the guard and missing-kind failures below.
    #[test]
    fn parses_all_kinds_and_dedups_listed() {
        let types = parse_type_sizes(SAMPLE);
        let objects = extract_objects(&types).expect("sample parses");
        // Channel's Inner duplicate is dropped in favour of Listed.
        assert_eq!(objects.len(), 5);
        let channels: Vec<_> = objects
            .iter()
            .filter(|o| o.name.contains("stream::Channel"))
            .collect();
        let [channel] = channels.as_slice() else {
            panic!("expected 1 deduplicated channel, got {}", channels.len());
        };
        assert_eq!(channel.kind, Kind::Listed);
        assert_eq!((channel.bytes, channel.block, channel.left), (512, 512, 0));

        let own = objects
            .iter()
            .find(|o| o.kind == Kind::Own)
            .expect("own row place");
        assert_eq!((own.bytes, own.block, own.left), (112, 128, 16));

        let pinned = objects
            .iter()
            .find(|o| o.kind == Kind::Pinned)
            .expect("pinned entry");
        assert_eq!((pinned.bytes, pinned.block, pinned.left), (64, 64, 0));

        let place = objects
            .iter()
            .find(|o| o.kind == Kind::Place)
            .expect("list place");
        assert_eq!((place.bytes, place.block, place.left), (80, 128, 48));
    }

    #[test]
    fn guard_catches_one_word_growth_and_missing_type() {
        let mut types = parse_type_sizes(SAMPLE);
        let objects = extract_objects(&types).expect("sample parses");
        let guards = [Guard {
            kind: Kind::Listed,
            needle: "carrick_kernel::stream::Channel<",
            max_x86: 512,
            max_arm64: 512,
        }];
        assert!(
            check_guards(&objects, &guards, CPUS[0]).is_empty(),
            "512 B fits in 512 B block"
        );

        // Grow Channel by one word (8 bytes): 512 -> 520 B -> block 1024 B.
        types
            .get_mut("carrick_mem::ref_::Listed<carrick_kernel::stream::Channel<Fake>>")
            .expect("channel")
            .bytes += 8;
        let grown = extract_objects(&types).expect("grown sample parses");
        let guards_with_missing = [
            guards[0],
            Guard {
                kind: Kind::Pool,
                needle: "carrick_kernel::NonExistent<",
                max_x86: 512,
                max_arm64: 512,
            },
        ];
        let violations = check_guards(&grown, &guards_with_missing, CPUS[0]);
        let [first, second] = violations.as_slice() else {
            panic!(
                "too large and missing must both be reported, got {}",
                violations.len()
            );
        };
        assert!(matches!(
            first,
            Violation::TooLarge {
                bytes: 520,
                block: 1_024,
                max_block: 512,
                ..
            }
        ));
        assert!(matches!(
            second,
            Violation::Missing {
                needle: "carrick_kernel::NonExistent<"
            }
        ));
    }

    #[test]
    fn empty_output_and_missing_kind_are_rejected() {
        let empty = parse_type_sizes("");
        assert!(
            extract_objects(&empty).is_err(),
            "missing: empty output must fail"
        );
        let without_pinned: String = SAMPLE
            .lines()
            .filter(|line| !line.contains("Pinned<"))
            .collect::<Vec<_>>()
            .join("\n");
        let partial = parse_type_sizes(&without_pinned);
        let err = extract_objects(&partial).expect_err("missing kind must fail");
        assert!(err.contains("missing"), "unexpected error: {err}");
    }
}

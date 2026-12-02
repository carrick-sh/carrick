//! Test-target lanes: every workspace test target belongs to exactly one gate.
//!
//! A test target that no gate runs is a test that does not exist. Integration
//! targets (`tests/*.rs`) are invisible to `cargo test --lib --bins`, so a test
//! that moves from a crate's `src/` into its `tests/` directory silently leaves
//! every gate. This module makes the lane DERIVED from Cargo metadata instead of
//! hand-listed in recipes:
//!
//! * A target's lane is declared next to the target, in its package manifest:
//!
//!   ```toml
//!   [package.metadata.carrick.test-lanes]
//!   "*" = "signed-hvf"                     # package default
//!   x86_kvm_run = "kvm"                    # one target
//!   live_vcpu = { lane = "manual", reason = "FreeBSD bhyve x86_64 host" }
//!   ```
//!
//!   An undeclared target is in the `host` lane: VM-free, run by `just test`.
//! * `test-lanes args --lane <lane>` prints the `cargo test` selection for a
//!   derived lane, one package per line, so the gate recipe never names targets.
//! * `test-lanes check` fails when a declaration names a missing target or an
//!   unknown lane, when a derived lane's recipe does not consume `test-lanes
//!   args`, or when a named-lane target is absent from its gate recipe.
//! * The same check fails when a crate whose library root is
//!   `#![cfg(target_os = "linux")]` has its lib tests in no Linux gate. macOS
//!   `just test` compiles such a crate empty, so it would pass there while
//!   running none of the crate's tests. A Linux gate is the `test-kvm` recipe
//!   (`-p <pkg>` and `--lib` on one line) or a `cargo test` step of
//!   `accept --profile linux-portable` naming `-p <pkg>`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use thiserror::Error;

/// How a lane reaches a gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// The recipe consumes `test-lanes args --lane <lane>`; it names no target.
    Derived(&'static str),
    /// One of these recipes (or a script it invokes) names `-p <pkg>` and
    /// `--test <target>` on one command line.
    Named(&'static [&'static str]),
    /// Some recipe runs `scripts/test-signed.sh <pkg>` (all of the package's
    /// test executables, signed).
    SignedPackage,
    /// No automated gate can run it (hardware no runner has). Every target here
    /// must carry a `reason`, and `check` prints the whole list.
    Manual,
}

#[derive(Debug, Clone, Copy)]
pub struct Lane {
    pub name: &'static str,
    pub gate: Gate,
}

/// The single source of lane names and the gate each one reaches.
pub const LANES: &[Lane] = &[
    Lane {
        name: "host",
        gate: Gate::Derived("test"),
    },
    Lane {
        name: "kvm",
        gate: Gate::Derived("test-kvm"),
    },
    Lane {
        name: "integration",
        gate: Gate::Named(&["test-integration"]),
    },
    Lane {
        name: "signed-cli",
        gate: Gate::Named(&["conformance-probes", "bench"]),
    },
    Lane {
        name: "signed-hvf",
        gate: Gate::SignedPackage,
    },
    Lane {
        name: "manual",
        gate: Gate::Manual,
    },
];

pub const DEFAULT_LANE: &str = "host";

#[derive(clap::Args, Debug, Clone)]
pub struct TestLanesArgs {
    #[command(subcommand)]
    pub action: TestLanesAction,
    #[arg(
        long,
        global = true,
        help = "Read `cargo metadata --no-deps` JSON from this file instead of running cargo"
    )]
    pub metadata: Option<PathBuf>,
}

#[derive(clap::Subcommand, Debug, Clone)]
pub enum TestLanesAction {
    #[command(about = "List every test target with its lane")]
    List,
    #[command(about = "Print `cargo test` package selections for a derived lane")]
    Args {
        #[arg(long)]
        lane: String,
        #[arg(
            long,
            default_value = "",
            allow_hyphen_values = true,
            help = "Feature flags appended for packages whose default features select platform-macos"
        )]
        platform_features: String,
        #[arg(long, conflicts_with = "exclude_package")]
        package: Option<String>,
        #[arg(long)]
        exclude_package: Option<String>,
    },
    #[command(about = "Fail unless every test target is covered by a gate recipe")]
    Check {
        #[arg(long, default_value = "justfile")]
        justfile: PathBuf,
    },
}

#[derive(Debug, Error)]
pub enum TestLanesError {
    #[error("cargo metadata: {0}")]
    Metadata(String),
    #[error("I/O error at '{}': {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid metadata JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unknown lane `{0}`")]
    UnknownLane(String),
    #[error("lane `{0}` is not derived; its gate recipe names its targets")]
    NotDerived(String),
    #[error("test-lanes check failed:\n{0}")]
    Check(String),
}

/// One `cargo test` target and the lane it resolved to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TestTarget {
    pub package: String,
    pub target: String,
    pub lane: String,
    pub reason: Option<String>,
    pub macos_default: bool,
}

fn lane_declaration(value: &Value) -> Option<(String, Option<String>)> {
    match value {
        Value::String(lane) => Some((lane.clone(), None)),
        Value::Object(table) => table.get("lane").and_then(Value::as_str).map(|lane| {
            (
                lane.to_owned(),
                table
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            )
        }),
        _ => None,
    }
}

/// Declared lanes remain required even if no integration target was discovered.
/// Use the same declaration parser as target resolution.
pub fn declared_lanes(metadata: &Value) -> BTreeSet<String> {
    metadata["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|package| {
            package
                .pointer("/metadata/carrick/test-lanes")
                .and_then(Value::as_object)
        })
        .flat_map(|declarations| declarations.values())
        .filter_map(lane_declaration)
        .map(|(lane, _)| lane)
        .collect()
}

/// Resolve every test target in the workspace and every declaration error.
pub fn resolve(metadata: &Value) -> (Vec<TestTarget>, Vec<String>) {
    let mut targets = Vec::new();
    let mut errors = Vec::new();
    let packages = metadata
        .get("packages")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    for package in packages {
        let name = package.get("name").and_then(Value::as_str).unwrap_or("");
        let all_targets = package
            .get("targets")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for target in all_targets {
            let is_bin = target
                .get("kind")
                .and_then(Value::as_array)
                .is_some_and(|kinds| kinds.iter().any(|kind| kind == "bin"));
            if is_bin && target.get("test").and_then(Value::as_bool) != Some(false) {
                let target_name = target.get("name").and_then(Value::as_str).unwrap_or("");
                let src_path_str = target.get("src_path").and_then(Value::as_str).unwrap_or("");
                let src_path = Path::new(src_path_str);
                let in_src_bin = src_path_str.contains("/src/bin/")
                    || src_path_str.ends_with("/src/bin")
                    || src_path.components().any(|c| c.as_os_str() == "bin");
                if in_src_bin && bin_target_has_tests(src_path) {
                    errors.push(format!(
                        "{name}::{target_name}: bin target contains #[test]; move tests to tests/ or src/lib.rs"
                    ));
                }
            }
        }
        let names: BTreeSet<&str> = all_targets
            .iter()
            .filter(|target| {
                target
                    .get("kind")
                    .and_then(Value::as_array)
                    .is_some_and(|kinds| kinds.iter().any(|kind| kind == "test"))
            })
            .filter_map(|target| target.get("name").and_then(Value::as_str))
            .collect();
        // A lib or bin unit-test exemption lives in its own table, never in
        // `test-lanes`: the receipt gate resolves a candidate's metadata with
        // the receipted baseline's xtask, whose `test-lanes` keys must stay
        // test targets.
        if let Some(lib) = package.pointer("/metadata/carrick/lib-lane") {
            let valid = lib.as_object().is_some_and(|table| {
                table.get("lane").and_then(Value::as_str) == Some("manual")
                    && table
                        .get("reason")
                        .and_then(Value::as_str)
                        .is_some_and(|r| !r.trim().is_empty())
            });
            if !valid {
                errors.push(format!(
                    "{name}: lib-lane must be {{ lane = \"manual\", reason }} with a non-empty reason"
                ));
            }
        }
        let declared = package
            .pointer("/metadata/carrick/test-lanes")
            .and_then(Value::as_object);
        let mut declarations: BTreeMap<&str, (String, Option<String>)> = BTreeMap::new();
        if let Some(declared) = declared {
            for (key, value) in declared {
                let parsed = lane_declaration(value);
                let Some((lane, reason)) = parsed else {
                    errors.push(format!(
                        "{name}: test-lanes.{key} must be a lane string or {{ lane, reason }}"
                    ));
                    continue;
                };
                if key != "*" && !names.contains(key.as_str()) {
                    errors.push(format!(
                        "{name}: test-lanes names `{key}`, which is not a test target of the package"
                    ));
                }
                if lane_of(&lane).is_none() {
                    errors.push(format!(
                        "{name}: test-lanes.{key} uses unknown lane `{lane}`"
                    ));
                }
                declarations.insert(key.as_str(), (lane, reason));
            }
        }
        let macos_default = package
            .pointer("/features/default")
            .and_then(Value::as_array)
            .is_some_and(|features| features.iter().any(|f| f == "platform-macos"));
        for target in names {
            let (lane, reason) = declarations
                .get(target)
                .or_else(|| declarations.get("*"))
                .cloned()
                .unwrap_or_else(|| (DEFAULT_LANE.to_owned(), None));
            targets.push(TestTarget {
                package: name.to_owned(),
                target: target.to_owned(),
                lane,
                reason,
                macos_default,
            });
        }
    }
    targets.sort();
    (targets, errors)
}

fn bin_target_has_tests(src_path: &Path) -> bool {
    target_tree_has_tests(src_path, &mut BTreeSet::new(), true)
}

/// A bin's tests may live in `mod worker;` beside `src/main.rs`, not in the
/// bin root. Follow only modules that the target declares: scanning the whole
/// `src` directory would also credit a different bin's tests to this target.
fn target_tree_has_tests(src_path: &Path, seen: &mut BTreeSet<PathBuf>, target_root: bool) -> bool {
    if !seen.insert(src_path.to_path_buf()) {
        return false;
    }
    let Ok(source) = std::fs::read_to_string(src_path) else {
        return false;
    };
    if source_has_test_attr(&source) {
        return true;
    }
    let Ok(file) = syn::parse_file(&source) else {
        return false;
    };
    let Some(parent) = src_path.parent() else {
        return false;
    };
    let stem = src_path.file_stem().unwrap_or_default();
    let module_dir = if target_root || matches!(stem.to_str(), Some("lib" | "main" | "mod")) {
        parent.to_path_buf()
    } else {
        parent.join(stem)
    };
    module_items_have_tests(file.items, &module_dir, parent, seen)
}

fn module_items_have_tests(
    items: Vec<syn::Item>,
    module_dir: &Path,
    explicit_base: &Path,
    seen: &mut BTreeSet<PathBuf>,
) -> bool {
    items.into_iter().any(|item| {
        let syn::Item::Mod(module) = item else {
            return false;
        };
        let module_name = module.ident.to_string();
        if let Some((_, nested)) = module.content {
            let nested_dir = module_dir.join(&module_name);
            return module_items_have_tests(nested, &nested_dir, &nested_dir, seen);
        }
        let explicit = module.attrs.iter().find_map(|attr| {
            if !attr.path().is_ident("path") {
                return None;
            }
            let syn::Meta::NameValue(value) = &attr.meta else {
                return None;
            };
            let syn::Expr::Lit(value) = &value.value else {
                return None;
            };
            let syn::Lit::Str(path) = &value.lit else {
                return None;
            };
            Some(explicit_base.join(path.value()))
        });
        let paths = explicit.into_iter().collect::<Vec<_>>();
        if !paths.is_empty() {
            return paths
                .iter()
                .any(|path| target_tree_has_tests(path, seen, false));
        }
        [
            module_dir.join(format!("{module_name}.rs")),
            module_dir.join(&module_name).join("mod.rs"),
        ]
        .iter()
        .any(|path| target_tree_has_tests(path, seen, false))
    })
}

/// Detect Rust unit-test attributes in source text while ignoring `//` line
/// comments: `#[test]`, `#[tokio::test]`, `#[core::prelude::v1::test]`,
/// `#[std::prelude::v1::test]`, and `#[cfg_attr(..., test)]` /
/// `#[cfg_attr(..., tokio::test...)]` (#3383).
fn source_has_test_attr(content: &str) -> bool {
    let mut stripped = String::with_capacity(content.len());
    for line in content.lines() {
        let code = line.split("//").next().unwrap_or("");
        stripped.push_str(code);
        stripped.push('\n');
    }
    let bytes = stripped.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'#' && bytes[i + 1] == b'[' {
            let mut depth = 1_usize;
            let mut j = i + 2;
            while j < bytes.len() && depth > 0 {
                match bytes[j] {
                    b'[' => depth += 1,
                    b']' => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            if depth == 0 {
                let inner = stripped[i + 2..j - 1].trim();
                if attr_is_test(inner) {
                    return true;
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
    false
}

fn attr_is_test(inner: &str) -> bool {
    let compact: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
    if matches!(
        compact.as_str(),
        "test" | "core::prelude::v1::test" | "std::prelude::v1::test"
    ) || compact == "tokio::test"
        || compact.starts_with("tokio::test(")
    {
        return true;
    }
    if let Some(rest) = compact
        .strip_prefix("cfg_attr(")
        .and_then(|r| r.strip_suffix(')'))
    {
        let mut depth = 0_usize;
        let mut start = 0_usize;
        let mut arg_index = 0_usize;
        for (idx, ch) in rest.char_indices() {
            match ch {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    if arg_index > 0 && attr_is_test(&rest[start..idx]) {
                        return true;
                    }
                    arg_index += 1;
                    start = idx + 1;
                }
                _ => {}
            }
        }
        if arg_index > 0 && attr_is_test(&rest[start..]) {
            return true;
        }
    }
    false
}

pub fn lane_of(name: &str) -> Option<&'static Lane> {
    LANES.iter().find(|lane| lane.name == name)
}

/// `cargo test` selections for a derived lane: one line per package.
pub fn lane_args(
    targets: &[TestTarget],
    lane: &str,
    platform_features: &str,
) -> Result<Vec<String>, TestLanesError> {
    match lane_of(lane) {
        None => return Err(TestLanesError::UnknownLane(lane.to_owned())),
        Some(Lane {
            gate: Gate::Derived(_),
            ..
        }) => {}
        Some(_) => return Err(TestLanesError::NotDerived(lane.to_owned())),
    }
    let mut by_package: BTreeMap<&str, (bool, Vec<&str>)> = BTreeMap::new();
    for target in targets.iter().filter(|target| target.lane == lane) {
        let entry = by_package
            .entry(target.package.as_str())
            .or_insert((target.macos_default, Vec::new()));
        entry.1.push(target.target.as_str());
    }
    Ok(by_package
        .into_iter()
        .map(|(package, (macos_default, names))| {
            let mut line = format!("-p {package}");
            for name in names {
                let _ = write!(line, " --test {name}");
            }
            if macos_default && !platform_features.trim().is_empty() {
                let _ = write!(line, " {}", platform_features.trim());
            }
            line
        })
        .collect())
}

/// Recipe body (backslash continuations joined) of `recipe` in `justfile`, plus
/// the text of every repository script the body invokes.
fn recipe_text(root: &Path, justfile: &str, recipe: &str) -> Option<String> {
    let mut lines = justfile.lines();
    let header = |line: &str| {
        let line = line.strip_prefix('@').unwrap_or(line);
        line.strip_prefix(recipe).is_some_and(|rest| {
            rest.starts_with(':') || rest.starts_with(' ') && rest.contains(':')
        })
    };
    lines.by_ref().find(|line| header(line))?;
    let mut body = String::new();
    for line in lines {
        if !line.is_empty() && !line.starts_with(' ') && !line.starts_with('\t') {
            break;
        }
        body.push_str(line);
        body.push('\n');
    }
    let mut text = body.replace("\\\n", " ");
    let scripts: BTreeSet<String> = text
        .split(|c: char| c.is_whitespace() || c == '"' || c == '\'')
        .map(|token| token.strip_prefix("./").unwrap_or(token))
        .filter(|token| token.starts_with("scripts/") && token.ends_with(".sh"))
        .map(str::to_owned)
        .collect();
    for script in scripts {
        if let Ok(source) = std::fs::read_to_string(root.join(&script)) {
            text.push('\n');
            text.push_str(&source.replace("\\\n", " "));
        }
    }
    let active_lines = text
        .lines()
        .map(|line| line.split('#').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let subrecipes: BTreeSet<String> = active_lines
        .split(|c: char| c.is_whitespace() || c == '"' || c == '\'')
        .filter(|token| token.starts_with("_test-"))
        .map(str::to_owned)
        .collect();
    for sub in subrecipes {
        if sub != recipe
            && let Some(sub_text) = recipe_text(root, justfile, &sub)
        {
            text.push('\n');
            text.push_str(&sub_text);
        }
    }
    Some(text)
}

fn line_selects(line: &str, package: &str, target: &str) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let pair = |flag: &str, value: &str| tokens.windows(2).any(|w| w[0] == flag && w[1] == value);
    pair("-p", package) && pair("--test", target)
}

/// Every coverage failure in `targets` against `justfile`.
pub fn coverage_errors(root: &Path, justfile: &str, targets: &[TestTarget]) -> Vec<String> {
    let mut errors = Vec::new();
    for lane in LANES {
        if let Gate::Derived(recipe) = lane.gate {
            let consumer = format!("test-lanes args --lane {}", lane.name);
            match recipe_text(root, justfile, recipe) {
                None => errors.push(format!(
                    "lane `{}`: gate recipe `{recipe}` is missing",
                    lane.name
                )),
                Some(text) if !text.contains(&consumer) => errors.push(format!(
                    "lane `{}`: recipe `{recipe}` does not consume `{consumer}`",
                    lane.name
                )),
                Some(_) => {}
            }
        }
    }
    for target in targets {
        let Some(lane) = lane_of(&target.lane) else {
            continue;
        };
        match lane.gate {
            Gate::Derived(_) => {}
            Gate::Named(recipes) => {
                let covered = recipes.iter().any(|recipe| {
                    recipe_text(root, justfile, recipe).is_some_and(|text| {
                        text.lines()
                            .any(|line| line_selects(line, &target.package, &target.target))
                    })
                });
                if !covered {
                    errors.push(format!(
                        "{}::{} is in lane `{}`, but none of {:?} runs `-p {} --test {}`",
                        target.package,
                        target.target,
                        lane.name,
                        recipes,
                        target.package,
                        target.target
                    ));
                }
            }
            Gate::SignedPackage => {
                let needle = format!("test-signed.sh {}", target.package);
                let covered = justfile.lines().any(|line| {
                    line.contains(&needle)
                        && line[line.find(&needle).unwrap_or(0) + needle.len()..]
                            .chars()
                            .next()
                            .is_none_or(char::is_whitespace)
                });
                if !covered {
                    errors.push(format!(
                        "{}::{} is in lane `signed-hvf`, but no recipe runs `{needle}`",
                        target.package, target.target
                    ));
                }
            }
            Gate::Manual => {
                if target
                    .reason
                    .as_deref()
                    .is_none_or(|reason| reason.trim().is_empty())
                {
                    errors.push(format!(
                        "{}::{} is in lane `manual` without a `reason`",
                        target.package, target.target
                    ));
                }
            }
        }
    }
    errors
}

/// Workspace packages whose library root is gated to Linux, with the source
/// path of that root. Their lib tests exist only where a Linux gate runs them.
pub fn linux_only_libs(metadata: &Value) -> Vec<(String, PathBuf)> {
    let packages = metadata
        .get("packages")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut libs = Vec::new();
    for package in packages {
        let name = package.get("name").and_then(Value::as_str).unwrap_or("");
        let lib = package
            .get("targets")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|target| {
                target
                    .get("kind")
                    .and_then(Value::as_array)
                    .is_some_and(|kinds| kinds.iter().any(|kind| kind == "lib"))
            });
        let Some(src) = lib
            .and_then(|lib| lib.get("src_path"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let src = PathBuf::from(src);
        if crate_root_is_linux_only(&src) {
            libs.push((name.to_owned(), src));
        }
    }
    libs.sort();
    libs
}

/// A crate-level `#![cfg(...)]` naming `target_os = "linux"`. Inner
/// attributes are only legal at the head of the file, so any such line is one.
fn crate_root_is_linux_only(src: &Path) -> bool {
    std::fs::read_to_string(src).is_ok_and(|text| {
        text.lines().any(|line| {
            let line = line.trim_start();
            line.starts_with("#![cfg(") && line.contains("target_os = \"linux\"")
        })
    })
}

/// Every Linux-only library in `libs` whose lib tests no Linux gate selects:
/// neither the `test-kvm` recipe (`-p <pkg>` and `--lib` on one line) nor a
/// `cargo test` step of `linux_portable` naming `-p <pkg>`.
pub fn linux_lib_errors(
    root: &Path,
    justfile: &str,
    libs: &[(String, PathBuf)],
    linux_portable: &[crate::accept::StepSpec],
) -> Vec<String> {
    let kvm = recipe_text(root, justfile, "test-kvm").unwrap_or_default();
    let mut errors = Vec::new();
    for (package, src) in libs {
        let in_kvm = kvm
            .lines()
            .any(|line| cargo_test_covers_unit(line, package, UnitTargetKind::Lib));
        let in_portable = linux_portable.iter().any(|step| {
            step.program == "cargo"
                && step.args.first() == Some(&"test")
                && step
                    .args
                    .windows(2)
                    .any(|w| w[0] == "-p" && w[1] == package.as_str())
        });
        if !in_kvm && !in_portable {
            errors.push(format!(
                "{package}: library root {} is Linux-only, but neither `test-kvm` (`-p {package} --lib`) nor an `accept --profile linux-portable` cargo test step selects it; macOS `just test` compiles it empty",
                src.display()
            ));
        }
    }
    errors
}

/// Top-level justfile recipes (expanded via `recipe_text` alongside every
/// `_test-unit-*` subrecipe) whose `-p <pkg> --lib` selections gate unit tests:
/// - `test`: `linux-unit-arm` (`ubuntu-24.04-arm`), `linux-unit-x86` (`ubuntu-latest`) via `just test-shard-{a,b}`, and `macos-unit-{a,b}` (`macos-15`)
/// - `test-kvm`: `x86-kvm-dispatch.yml` and `kernel-runtime.yml` (`kvm` profile)
/// - `test-kernel-semantics`: `portable` (`ubuntu-latest`) and `kernel-linux-native` (`ubuntu-24.04-arm`)
pub const UNIT_TEST_RECIPES: &[&str] = &["test", "test-kvm", "test-kernel-semantics"];

/// One workspace package whose `lib` and/or `bin` targets contain unit tests.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnitTestPackage {
    pub package: String,
    /// Representative source path for diagnostics (`lib` root when the library
    /// has unit tests, otherwise the first tested `bin` root).
    pub src_path: PathBuf,
    /// True when the package's `lib` target contains unit tests.
    pub has_lib_tests: bool,
    /// Named `bin` targets `(bin_name, src_path)` that contain unit tests.
    /// Tracked alongside `has_lib_tests` so neither a lib+bin crate nor a
    /// multi-bin crate can slip past with an incomplete target filter (#3383).
    pub bin_targets: Vec<(String, PathBuf)>,
}

/// Workspace packages that have a `lib` and/or `bin` target containing unit
/// tests, sorted by package name.
pub fn unit_test_packages(metadata: &Value) -> Vec<UnitTestPackage> {
    let packages = metadata
        .get("packages")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut found = Vec::new();
    for package in packages {
        let name = package.get("name").and_then(Value::as_str).unwrap_or("");
        let targets = package
            .get("targets")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut bins: Vec<(String, PathBuf)> = targets
            .iter()
            .filter(|target| {
                target
                    .get("kind")
                    .and_then(Value::as_array)
                    .is_some_and(|kinds| kinds.iter().any(|k| k == "bin"))
                    && target.get("test").and_then(Value::as_bool) != Some(false)
            })
            .filter_map(|target| {
                let bin_name = target.get("name").and_then(Value::as_str)?;
                let src_path = target.get("src_path").and_then(Value::as_str)?;
                Some((bin_name.to_owned(), PathBuf::from(src_path)))
            })
            .collect();
        bins.sort();
        let lib_src = targets.iter().find_map(|target| {
            let is_lib = target
                .get("kind")
                .and_then(Value::as_array)
                .is_some_and(|kinds| kinds.iter().any(|k| k == "lib"));
            (is_lib && target.get("test").and_then(Value::as_bool) != Some(false))
                .then(|| target.get("src_path").and_then(Value::as_str))
                .flatten()
                .map(PathBuf::from)
        });
        let has_lib_tests = lib_src
            .as_ref()
            .is_some_and(|src_path| target_tree_has_tests(src_path, &mut BTreeSet::new(), true));
        let mut bin_targets = Vec::new();
        for (bin_name, src_path) in bins {
            if bin_target_has_tests(&src_path) {
                bin_targets.push((bin_name, src_path));
            }
        }
        if has_lib_tests || !bin_targets.is_empty() {
            let src_path = if has_lib_tests {
                lib_src.unwrap_or_else(|| bin_targets[0].1.clone())
            } else {
                bin_targets[0].1.clone()
            };
            found.push(UnitTestPackage {
                package: name.to_owned(),
                src_path,
                has_lib_tests,
                bin_targets,
            });
        }
    }
    found.sort();
    found
}

/// True iff a shell command line actually executes `cargo test` for `package`'s
/// unit tests (rejecting comments, non-test verbs like `cargo build`,
/// `--no-run`, `--doc`, `--test`/`--tests`, `--example`, `--bench`, and
/// `--lib` on a bin-only crate) (#3383).
/// Locate a `cargo test` invocation at command position (after optional
/// `env`, `VAR=val`, `{{_admit}}`, or `exec` prefixes — never after `echo` or
/// inside a `#` comment) and return the arguments following `test`.
fn cargo_test_args_in_segment<'a>(tokens: &'a [&'a str]) -> Option<&'a [&'a str]> {
    let mut idx = 0;
    while idx < tokens.len() {
        let tok = tokens[idx];
        if tok == "cargo" || tok == "{{_cargo}}" || tok.ends_with("/cargo") {
            idx += 1;
            break;
        }
        if tok == "env" || tok == "exec" || tok == "{{_admit}}" || tok.contains('=') {
            idx += 1;
            continue;
        }
        return None;
    }
    while idx < tokens.len() {
        let tok = tokens[idx];
        if matches!(
            tok,
            "--locked" | "--offline" | "--frozen" | "-q" | "--quiet" | "-v" | "--verbose"
        ) {
            idx += 1;
        } else if matches!(tok, "--config" | "--color" | "--manifest-path" | "-Z") {
            idx += 2;
        } else if tok.starts_with("--config=")
            || tok.starts_with("--color=")
            || tok.starts_with("--manifest-path=")
        {
            idx += 1;
        } else {
            break;
        }
    }
    if tokens.get(idx) == Some(&"test") {
        Some(&tokens[idx + 1..])
    } else {
        None
    }
}

/// Split only at shell control operators outside quotes. A quoted example such
/// as `echo 'before; cargo test -p demo; after'` must not become an executable
/// cargo segment in the coverage audit.
fn shell_command_segments(line: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0;
    let mut quote = None;
    let mut escaped = false;
    for (index, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if Some(ch) == quote {
            quote = None;
            continue;
        }
        if quote.is_none() {
            if ch == '\'' || ch == '"' {
                quote = Some(ch);
            } else if ch == '#'
                && (index == 0
                    || line[..index].chars().next_back().is_some_and(|prior| {
                        prior.is_whitespace() || matches!(prior, ';' | '&' | '|')
                    }))
            {
                segments.push(&line[start..index]);
                return segments;
            } else if matches!(ch, ';' | '&' | '|') {
                segments.push(&line[start..index]);
                start = index + ch.len_utf8();
            }
        }
    }
    if quote.is_none() && !escaped {
        segments.push(&line[start..]);
    }
    segments
}

/// Keep quoted assignment values as one token. Splitting on whitespace would
/// turn `NOTE='x cargo test -p demo --lib y' true` into a fake cargo command.
fn shell_tokens(segment: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut start = None;
    let mut quote = None;
    let mut escaped = false;
    for (index, ch) in segment.char_indices() {
        if start.is_none() && !ch.is_whitespace() {
            start = Some(index);
        }
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if Some(ch) == quote {
            quote = None;
        } else if quote.is_none() {
            if ch == '\'' || ch == '"' {
                quote = Some(ch);
            } else if ch.is_whitespace()
                && let Some(begin) = start.take()
            {
                tokens.push(&segment[begin..index]);
            }
        }
    }
    if quote.is_some() || escaped {
        return Vec::new();
    }
    if let Some(begin) = start {
        tokens.push(&segment[begin..]);
    }
    tokens
}

/// A shell-encoded argument can change meaning after the audit tokenizes it.
fn cargo_test_arg_is_literal(arg: &str) -> bool {
    arg.chars().all(|ch| {
        ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '=' | '.' | ',' | ':' | '/')
    }) || matches!(
        arg,
        "{{ARGS}}" | "{{_platform_features}}" | "$pkgs" | "\"$@\""
    )
}

fn cargo_test_does_not_run_all(args: &[&str]) -> bool {
    let mut index = 0;
    while index < args.len() {
        let arg = args[index];
        if !cargo_test_arg_is_literal(arg) {
            return true;
        }
        if matches!(
            arg,
            "--no-run" | "--doc" | "--help" | "-h" | "--version" | "-V"
        ) {
            return true;
        }
        if arg == "--" {
            // Harness arguments can list or filter tests. The broad unit
            // shard handles its known skip/serial pair separately.
            return index + 1 < args.len();
        }
        if matches!(
            arg,
            "-p" | "--package"
                | "--bin"
                | "--test"
                | "--example"
                | "--bench"
                | "--features"
                | "--target"
                | "--jobs"
                | "--manifest-path"
                | "--profile"
                | "--config"
                | "--color"
                | "--exclude"
        ) {
            index += 2;
            continue;
        }
        if !(arg.starts_with('-')
            || matches!(
                arg,
                "{{ARGS}}" | "{{_platform_features}}" | "$pkgs" | "\"$@\""
            ))
        {
            return true;
        }
        index += 1;
    }
    false
}

fn cargo_test_covers_x86_root(line: &str, package: &str, target: &str, is_lib: bool) -> bool {
    if is_lib {
        return cargo_test_covers_unit(line, package, UnitTargetKind::Lib);
    }
    // A later segment may be guarded by `true ||` or `false &&`; only the
    // first command is guaranteed to be reached when this recipe line runs.
    for segment in shell_command_segments(line).into_iter().take(1) {
        let tokens = shell_tokens(segment);
        let Some(args) = cargo_test_args_in_segment(&tokens) else {
            continue;
        };
        if cargo_test_does_not_run_all(args) {
            continue;
        }
        let mut has_pkg = false;
        let mut has_matching_test = false;
        let mut has_tests = false;
        let mut has_all_targets = false;
        let mut has_other_target = false;
        let mut disqualified = false;
        let mut i = 0;
        while i < args.len() {
            let tok = args[i];
            if tok == "--" {
                break;
            }
            match tok {
                "-p" | "--package" => {
                    if args.get(i + 1) == Some(&package) {
                        has_pkg = true;
                    }
                    i += 2;
                    continue;
                }
                t if t.starts_with("--package=") => {
                    if t.strip_prefix("--package=") == Some(package) {
                        has_pkg = true;
                    }
                }
                "--no-run" | "--doc" => {
                    disqualified = true;
                    break;
                }
                "--test" => {
                    if args.get(i + 1) == Some(&target) {
                        has_matching_test = true;
                    } else {
                        has_other_target = true;
                    }
                    i += 2;
                    continue;
                }
                t if t.starts_with("--test=") => {
                    if t.strip_prefix("--test=") == Some(target) {
                        has_matching_test = true;
                    } else {
                        has_other_target = true;
                    }
                }
                "--tests" => has_tests = true,
                "--all-targets" => has_all_targets = true,
                "--lib" | "--bins" | "--examples" | "--benches" => has_other_target = true,
                "--bin" | "--example" | "--bench" => {
                    has_other_target = true;
                    i += 2;
                    continue;
                }
                t if t.starts_with("--bin=")
                    || t.starts_with("--example=")
                    || t.starts_with("--bench=") =>
                {
                    has_other_target = true;
                }
                _ => {}
            }
            i += 1;
        }
        if disqualified || !has_pkg {
            continue;
        }
        if has_matching_test || has_tests || has_all_targets || !has_other_target {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy)]
enum UnitTargetKind<'a> {
    Lib,
    Bin(&'a str),
}

fn cargo_test_covers_unit(line: &str, package: &str, target: UnitTargetKind<'_>) -> bool {
    for segment in shell_command_segments(line).into_iter().take(1) {
        let tokens = shell_tokens(segment);
        let Some(args) = cargo_test_args_in_segment(&tokens) else {
            continue;
        };
        if cargo_test_does_not_run_all(args) {
            continue;
        }
        let mut has_pkg = false;
        let mut has_lib = false;
        let mut has_bins = false;
        let mut has_any_bin = false;
        let mut has_matching_bin = false;
        let mut has_other_target = false;
        let mut has_all_targets = false;
        let mut disqualified = false;
        let mut i = 0;
        while i < args.len() {
            let tok = args[i];
            if tok == "--" {
                break;
            }
            match tok {
                "-p" | "--package" => {
                    if args.get(i + 1) == Some(&package) {
                        has_pkg = true;
                    }
                    i += 2;
                    continue;
                }
                t if t.starts_with("--package=") => {
                    if t.strip_prefix("--package=") == Some(package) {
                        has_pkg = true;
                    }
                }
                "--no-run" | "--doc" => {
                    disqualified = true;
                    break;
                }
                "--test" | "--example" | "--bench" => {
                    has_other_target = true;
                    i += 2;
                    continue;
                }
                "--tests" | "--examples" | "--benches" => {
                    has_other_target = true;
                }
                t if t.starts_with("--test=")
                    || t.starts_with("--example=")
                    || t.starts_with("--bench=") =>
                {
                    has_other_target = true;
                }
                "--lib" => has_lib = true,
                "--bins" => {
                    has_bins = true;
                    has_any_bin = true;
                }
                "--bin" => {
                    has_any_bin = true;
                    if let UnitTargetKind::Bin(expected) = target
                        && args.get(i + 1) == Some(&expected)
                    {
                        has_matching_bin = true;
                    }
                    i += 2;
                    continue;
                }
                t if t.starts_with("--bin=") => {
                    has_any_bin = true;
                    if let UnitTargetKind::Bin(expected) = target
                        && t.strip_prefix("--bin=") == Some(expected)
                    {
                        has_matching_bin = true;
                    }
                }
                "--all-targets" => has_all_targets = true,
                _ => {}
            }
            i += 1;
        }
        if disqualified || !has_pkg {
            continue;
        }
        let target_matches = match target {
            UnitTargetKind::Lib => {
                has_lib || has_all_targets || (!has_any_bin && !has_other_target)
            }
            UnitTargetKind::Bin(_) => {
                has_bins
                    || has_matching_bin
                    || has_all_targets
                    || (!has_lib && !has_any_bin && !has_other_target)
            }
        };
        if target_matches {
            return true;
        }
    }
    false
}

/// Every package in `packages` whose lib/bin unit tests no lane runs.
pub fn unit_test_errors(
    root: &Path,
    justfile: &str,
    workflow: &str,
    packages: &[UnitTestPackage],
    platform_closure: &BTreeSet<String>,
    exempt: &BTreeSet<String>,
) -> Vec<String> {
    let recipe_bodies: Vec<String> = UNIT_TEST_RECIPES
        .iter()
        .copied()
        .filter_map(|recipe| recipe_text(root, justfile, recipe))
        .collect();
    let x86_commands = x86_job_commands(workflow).unwrap_or_default();
    let mut errors = Vec::new();
    for unit in packages {
        let package = &unit.package;
        let in_closure = platform_closure.contains(package);
        let is_exempt = exempt.contains(package);
        if in_closure || is_exempt {
            continue;
        }
        if unit.has_lib_tests {
            let covered = recipe_bodies.iter().any(|text| {
                text.lines()
                    .any(|line| cargo_test_covers_unit(line, package, UnitTargetKind::Lib))
            }) || x86_commands
                .iter()
                .any(|line| cargo_test_covers_unit(line, package, UnitTargetKind::Lib));
            if !covered {
                errors.push(format!(
                    "{package}: has lib/bin unit tests ({}) that no lane runs: not in the carrick-cli platform closure, no recipe line `-p {package} --lib`, not in ci.yml `{X86_HOST_JOB}`, and no `lib-lane` manual exemption",
                    unit.src_path.display()
                ));
            }
        }
        for (bin_name, bin_src) in &unit.bin_targets {
            let covered = recipe_bodies.iter().any(|text| {
                text.lines().any(|line| {
                    cargo_test_covers_unit(line, package, UnitTargetKind::Bin(bin_name))
                })
            }) || x86_commands
                .iter()
                .any(|line| cargo_test_covers_unit(line, package, UnitTargetKind::Bin(bin_name)));
            if !covered {
                errors.push(format!(
                    "{package}: has bin `{bin_name}` unit tests ({}) that no lane runs: not in the carrick-cli platform closure, no recipe line `-p {package} --bin {bin_name}`, not in ci.yml `{X86_HOST_JOB}`, and no `lib-lane` manual exemption",
                    bin_src.display()
                ));
            }
        }
    }
    errors
}

fn lib_exemptions(metadata: &Value) -> BTreeMap<String, String> {
    metadata
        .get("packages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|package| {
            let name = package.get("name").and_then(Value::as_str)?;
            let lib = package
                .pointer("/metadata/carrick/lib-lane")
                .and_then(Value::as_object)?;
            if lib.get("lane").and_then(Value::as_str) != Some("manual") {
                return None;
            }
            let reason = lib
                .get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|r| !r.is_empty())?;
            Some((name.to_owned(), reason.to_owned()))
        })
        .collect()
}

fn load_platform_closure(
    root: &Path,
    justfile_path: &Path,
) -> Result<BTreeSet<String>, TestLanesError> {
    let mut command = Command::new("just");
    command
        .current_dir(root)
        .arg("--justfile")
        .arg(justfile_path)
        .arg("_platform_crates");
    if std::env::var_os("CARRICK_XTASK_BIN").is_none()
        && let Ok(exe) = std::env::current_exe()
    {
        command.env("CARRICK_XTASK_BIN", exe);
    }
    let output = command.output().map_err(|source| TestLanesError::Io {
        path: PathBuf::from("just"),
        source,
    })?;
    if !output.status.success() {
        return Err(TestLanesError::Check(format!(
            "just _platform_crates failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let tokens: Vec<&str> = stdout.split_whitespace().collect();
    let mut closure: BTreeSet<String> = tokens
        .windows(2)
        .filter(|w| w[0] == "-p")
        .map(|w| w[1].to_owned())
        .collect();
    // `just _platform_crates` resolves only the audit host. Replace it with
    // the exact CI host set, including Linux arm64: retaining the local set
    // makes the verdict change with the machine running this check.
    if !closure.is_empty() && root.join("crates/carrick-cli/Cargo.toml").is_file() {
        closure.clear();
        let mut linux_closure = BTreeSet::new();
        let mut macos_closure = BTreeSet::new();
        for (triple, extra_args) in [
            (
                "x86_64-unknown-linux-gnu",
                &[
                    "--no-default-features",
                    "--features",
                    "syscall-shim,platform-linux",
                ][..],
            ),
            (
                "aarch64-unknown-linux-gnu",
                &[
                    "--no-default-features",
                    "--features",
                    "syscall-shim,platform-linux",
                ][..],
            ),
            ("aarch64-apple-darwin", &[][..]),
        ] {
            let mut tree = Command::new("cargo");
            tree.current_dir(root)
                .args(["--locked", "tree", "--target", triple, "-p", "carrick-cli"])
                .args(extra_args)
                .args(["--prefix", "none"]);
            let out = tree.output().map_err(|source| TestLanesError::Io {
                path: PathBuf::from("cargo"),
                source,
            })?;
            if !out.status.success() {
                return Err(TestLanesError::Check(format!(
                    "cargo tree for {triple} failed ({}): {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some(pkg) = line.split_whitespace().next()
                    && pkg.starts_with("carrick-")
                {
                    if triple.ends_with("linux-gnu") {
                        linux_closure.insert(pkg.to_owned());
                    } else {
                        macos_closure.insert(pkg.to_owned());
                    }
                }
            }
        }
        // The Linux workspace shard removes these serial packages from its
        // `$pkgs` selection, and their dedicated recipes must cover each
        // named unit target. The Mac workspace shard has literal --exclude
        // flags; read those from the actual recipe instead of assuming every
        // macOS dependency is included by --workspace.
        let linux_serial = ["carrick-cli", "carrick-runtime", "carrick-host"];
        let justfile =
            std::fs::read_to_string(justfile_path).map_err(|source| TestLanesError::Io {
                path: justfile_path.to_path_buf(),
                source,
            })?;
        let platform_recipe = recipe_text(root, &justfile, "_platform_crates")
            .ok_or_else(|| TestLanesError::Check("missing _platform_crates recipe".into()))?;
        let expected_pipeline = "--prefix none | grep -oE '^carrick-[a-z0-9-]+' | sort -u | sed 's/^/-p /' | tr '\\n' ' ')\"";
        let production_assignment = format!(
            "pkgs=\"$({{{{_admit}}}} {{{{_cargo}}}} tree -p carrick-cli {{{{_platform_features}}}} {expected_pipeline}"
        );
        let fixture_assignment =
            format!("pkgs=\"$(cargo tree --locked -p carrick-cli {expected_pipeline}");
        let platform_assignments: Vec<&str> = platform_recipe
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("pkgs="))
            .collect();
        if platform_assignments.len() != 1
            || (platform_assignments[0] != production_assignment
                && platform_assignments[0] != fixture_assignment)
        {
            return Err(TestLanesError::Check(
                "_platform_crates must derive its full package set from cargo tree without a package filter"
                    .into(),
            ));
        }
        let unit_workspace = recipe_text(root, &justfile, "_test-unit-workspace")
            .ok_or_else(|| TestLanesError::Check("missing _test-unit-workspace recipe".into()))?;
        // The Linux selection is derived from `_platform_crates` and removes
        // only the three serial packages, which have dedicated recipes. A
        // changed `$pkgs` filter must be audited before this closure can
        // claim coverage for every Linux dependency.
        let expected_pkgs = "pkgs=\"$(just --justfile {{justfile()}} _platform_crates | sed -E 's/-p carrick-(cli|runtime|host) //g')\"";
        let assignments: Vec<&str> = unit_workspace
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("pkgs="))
            .collect();
        if assignments.len() != 1 || assignments[0] != expected_pkgs {
            return Err(TestLanesError::Check(
                "_test-unit-workspace must derive $pkgs from _platform_crates while removing only cli/runtime/host"
                    .into(),
            ));
        }
        // A shell terminal command before the second pass can make one half
        // of the split shard unreachable even when both Cargo lines exist.
        if unit_workspace.lines().any(|line| {
            line.split('#')
                .next()
                .unwrap_or("")
                .split(|ch: char| !ch.is_ascii_alphabetic())
                .any(|token| matches!(token, "exec" | "exit" | "return" | "break" | "continue"))
        }) {
            return Err(TestLanesError::Check(
                "_test-unit-workspace contains a shell terminal command before both unit passes"
                    .into(),
            ));
        }
        let mut macos_excluded = BTreeSet::new();
        let mut linux_full = false;
        let mut linux_skip_serial = false;
        let mut linux_only_serial = false;
        let mut macos_full = false;
        let mut macos_skip_serial = false;
        let mut macos_only_serial = false;
        for line in unit_workspace.lines() {
            for segment in shell_command_segments(line).into_iter().take(1) {
                let tokens = shell_tokens(segment);
                let Some(args) = cargo_test_args_in_segment(&tokens) else {
                    continue;
                };
                if !args.iter().all(|arg| cargo_test_arg_is_literal(arg))
                    || args.iter().any(|arg| {
                        matches!(
                            *arg,
                            "--no-run" | "--doc" | "--help" | "-h" | "--version" | "-V"
                        )
                    })
                    || !args.contains(&"--lib")
                    || !args.contains(&"--bins")
                {
                    continue;
                }
                let skips_serial = args
                    .iter()
                    .position(|arg| *arg == "--")
                    .is_some_and(|index| {
                        args[index + 1..] == ["--skip", "serial_host"]
                            && !cargo_test_does_not_run_all(&args[..index])
                    });
                let only_serial = args.last() == Some(&"serial_host")
                    && !args.contains(&"--")
                    && !cargo_test_does_not_run_all(&args[..args.len() - 1]);
                let full = !cargo_test_does_not_run_all(args) && !only_serial;
                if args.contains(&"$pkgs") {
                    linux_full |= full;
                    linux_skip_serial |= skips_serial;
                    linux_only_serial |= only_serial;
                }
                if !args.contains(&"--workspace") {
                    continue;
                }
                macos_full |= full;
                macos_skip_serial |= skips_serial;
                macos_only_serial |= only_serial;
                for pair in args.windows(2) {
                    if pair[0] == "--exclude" {
                        macos_excluded.insert(pair[1].to_owned());
                    }
                }
            }
        }
        let linux_unit_command = linux_full || (linux_skip_serial && linux_only_serial);
        let macos_unit_command = macos_full || (macos_skip_serial && macos_only_serial);
        if !linux_unit_command || !macos_unit_command {
            return Err(TestLanesError::Check(format!(
                "_test-unit-workspace must run lib and bin targets on both Linux ($pkgs) and macOS (--workspace): linux={linux_unit_command} macos={macos_unit_command}"
            )));
        }
        closure.extend(
            linux_closure
                .into_iter()
                .filter(|pkg| !linux_serial.contains(&pkg.as_str())),
        );
        closure.extend(
            macos_closure
                .into_iter()
                .filter(|pkg| !macos_excluded.contains(pkg)),
        );
    }
    Ok(closure)
}

/// The CI job that runs x86_64-only host tests (#1269): every other host-lane
/// job is arm64, where an x86_64-gated target compiles to zero tests.
pub const X86_HOST_JOB: &str = "x86-host-tests";

/// Host-lane roots that exist only on x86_64 Linux and similar hosts: a
/// crate-level `#![cfg(...)]` naming `target_arch = "x86_64"` and no
/// `target_os`, or a Linux x86_64 root in the VM-free soft carrier. Other
/// OS-gated roots, such as bhyve's or NVMM's, have their own lanes. Returns
/// `(package, target, root)` for library roots and tests in the `host` lane.
pub fn x86_only_roots(metadata: &Value, targets: &[TestTarget]) -> Vec<(String, String, PathBuf)> {
    let mut roots = Vec::new();
    for package in metadata
        .get("packages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = package.get("name").and_then(Value::as_str).unwrap_or("");
        for target in package
            .get("targets")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let kinds = target.get("kind").and_then(Value::as_array);
            let has = |kind: &str| kinds.is_some_and(|kinds| kinds.iter().any(|k| k == kind));
            let target_name = target.get("name").and_then(Value::as_str).unwrap_or("");
            let host_test = has("test")
                && targets
                    .iter()
                    .any(|t| t.package == name && t.target == target_name && t.lane == "host");
            if !(has("lib") || host_test) {
                continue;
            }
            let Some(src) = target.get("src_path").and_then(Value::as_str) else {
                continue;
            };
            let src = PathBuf::from(src);
            if root_is_x86_64_only(&src, name == "carrick-vmm-soft") {
                roots.push((name.to_owned(), target_name.to_owned(), src));
            }
        }
    }
    roots.sort();
    roots
}

fn root_is_x86_64_only(src: &Path, include_linux: bool) -> bool {
    std::fs::read_to_string(src).is_ok_and(|text| {
        text.lines().any(|line| {
            let line = line.trim_start();
            line.starts_with("#![cfg(")
                && line.contains("target_arch = \"x86_64\"")
                && (!line.contains("target_os")
                    || (include_linux && line.contains("target_os = \"linux\"")))
        })
    })
}

/// The `cargo test` command lines of [`X86_HOST_JOB`] in `workflow` (the
/// text of `.github/workflows/ci.yml`), or an error when the job is missing
/// or does not run on an x86_64 hosted runner.
fn x86_job_commands(workflow: &str) -> Result<Vec<String>, String> {
    let docs = yaml_rust2::YamlLoader::load_from_str(workflow)
        .map_err(|e| format!("ci.yml does not parse: {e}"))?;
    let job = &docs.first().ok_or_else(|| "ci.yml is empty".to_owned())?["jobs"][X86_HOST_JOB];
    if job.is_badvalue() {
        return Err(format!("ci.yml has no `{X86_HOST_JOB}` job"));
    }
    if job["runs-on"].as_str() != Some("ubuntu-latest") {
        return Err(format!(
            "ci.yml `{X86_HOST_JOB}` must run on ubuntu-latest (x86_64)"
        ));
    }
    let expected_condition =
        "needs.changes.outputs.lower_layer != 'true' && needs.changes.outputs.heavy == 'true'";
    if !job["if"].is_badvalue() && job["if"].as_str() != Some(expected_condition) {
        return Err(format!(
            "ci.yml `{X86_HOST_JOB}` has an unexpected condition; its tests are not guaranteed to run"
        ));
    }
    Ok(job["steps"]
        .as_vec()
        .into_iter()
        .flatten()
        .filter(|step| step["if"].is_badvalue())
        .filter_map(|step| step["run"].as_str())
        // Credit only simple, unconditional Cargo test steps. Any other
        // executable line could bypass a later test command (for example,
        // `exit 0` or a shell control block).
        .filter(|script| {
            !script.lines().any(|line| {
                let command = line.split('#').next().unwrap_or("").trim();
                !command.is_empty()
                    && (!command.starts_with("cargo test ")
                        || [";", "&&", "||", "|", "$(", "`"]
                            .iter()
                            .any(|operator| command.contains(operator)))
            })
        })
        .flat_map(str::lines)
        .filter(|line| {
            let uncommented = line.split('#').next().unwrap_or("").trim();
            uncommented.contains("cargo") && uncommented.contains("test")
        })
        .map(str::to_owned)
        .collect())
}

/// Every x86_64-only host-lane root that [`X86_HOST_JOB`] doesn't select
/// with `-p <package>`: arm64 `just test` compiles it to zero tests, so no
/// gate would run it (#1269).
pub fn x86_root_errors(workflow: &str, roots: &[(String, String, PathBuf)]) -> Vec<String> {
    if roots.is_empty() {
        return Vec::new();
    }
    let commands = match x86_job_commands(workflow) {
        Ok(commands) => commands,
        Err(error) => {
            return roots
                .iter()
                .map(|(package, target, src)| {
                    format!(
                        "{package}::{target}: root {} is x86_64-only, but {error}; arm64 host-lane jobs compile it to zero tests",
                        src.display()
                    )
                })
                .collect();
        }
    };
    roots
        .iter()
        .filter(|(package, target, src)| {
            let is_lib = src.file_name().is_some_and(|n| n == "lib.rs");
            !commands
                .iter()
                .any(|line| cargo_test_covers_x86_root(line, package, target, is_lib))
        })
        .map(|(package, target, src)| {
            format!(
                "{package}::{target}: root {} is x86_64-only, but ci.yml `{X86_HOST_JOB}` runs no `cargo test -p {package}`; arm64 host-lane jobs compile it to zero tests",
                src.display()
            )
        })
        .collect()
}

/// Contract bindings (`[bindings]` in `conformance-contracts/contracts/*.toml`)
/// whose path names an integration test target (`<crate>::<target>::...`).
/// Returns `(contract file, binding, target)` triples and parse errors.
pub fn contract_test_bindings(
    root: &Path,
    targets: &[TestTarget],
) -> (Vec<(String, String, TestTarget)>, Vec<String>) {
    let mut bound = Vec::new();
    let mut errors = Vec::new();
    let dir = root.join("conformance-contracts/contracts");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return (bound, vec![format!("cannot read {}", dir.display())]);
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    files.sort();
    for file in files {
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let parsed: toml::Value = match std::fs::read_to_string(&file)
            .map_err(|e| e.to_string())
            .and_then(|text| text.parse().map_err(|e: toml::de::Error| e.to_string()))
        {
            Ok(value) => value,
            Err(error) => {
                errors.push(format!("{name}: {error}"));
                continue;
            }
        };
        let Some(bindings) = parsed.get("bindings").and_then(toml::Value::as_table) else {
            continue;
        };
        for (layer, value) in bindings {
            if layer == "unresolved" {
                continue;
            }
            let Some(entries) = value.as_array() else {
                errors.push(format!("{name}: bindings.{layer} must be a TOML array"));
                continue;
            };
            for entry in entries {
                let Some(text) = entry.as_str() else {
                    errors.push(format!("{name}: bindings.{layer} entries must be strings"));
                    continue;
                };
                for binding in text.split(';') {
                    let path = binding.split_whitespace().next().unwrap_or("");
                    let mut segments = path.split("::");
                    let (Some(package), Some(target)) = (segments.next(), segments.next()) else {
                        continue;
                    };
                    let package = package.strip_prefix("doctest:").unwrap_or(package);
                    let target = target.split('{').next().unwrap_or(target);
                    if let Some(found) = targets
                        .iter()
                        .find(|t| t.package == package && t.target == target)
                    {
                        bound.push((name.clone(), path.to_owned(), found.clone()));
                    }
                }
            }
        }
    }
    (bound, errors)
}

fn load_metadata(root: &Path, file: Option<&Path>) -> Result<Value, TestLanesError> {
    if let Some(file) = file {
        let text = std::fs::read_to_string(file).map_err(|source| TestLanesError::Io {
            path: file.to_path_buf(),
            source,
        })?;
        return Ok(serde_json::from_str(&text)?);
    }
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .current_dir(root)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--locked",
            "--offline",
        ])
        .output()
        .map_err(|source| TestLanesError::Io {
            path: root.to_path_buf(),
            source,
        })?;
    if !output.status.success() {
        return Err(TestLanesError::Metadata(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

pub fn run(
    root: &Path,
    args: TestLanesArgs,
    writer: &mut dyn std::io::Write,
) -> Result<(), TestLanesError> {
    let metadata = load_metadata(root, args.metadata.as_deref())?;
    let (targets, mut errors) = resolve(&metadata);
    let io = |source| TestLanesError::Io {
        path: PathBuf::from("stdout"),
        source,
    };
    match args.action {
        TestLanesAction::List => {
            for target in &targets {
                writeln!(
                    writer,
                    "{:<12} {}::{}",
                    target.lane, target.package, target.target
                )
                .map_err(io)?;
            }
        }
        TestLanesAction::Args {
            lane,
            platform_features,
            package,
            exclude_package,
        } => {
            if !errors.is_empty() {
                return Err(TestLanesError::Check(errors.join("\n")));
            }
            let selected: Vec<_> = targets
                .into_iter()
                .filter(|target| {
                    package.as_ref().is_none_or(|p| p == &target.package)
                        && exclude_package
                            .as_ref()
                            .is_none_or(|p| p != &target.package)
                })
                .collect();
            for line in lane_args(&selected, &lane, &platform_features)? {
                writeln!(writer, "{line}").map_err(io)?;
            }
        }
        TestLanesAction::Check { justfile } => {
            let path = root.join(&justfile);
            let text = std::fs::read_to_string(&path).map_err(|source| TestLanesError::Io {
                path: path.clone(),
                source,
            })?;
            errors.extend(coverage_errors(root, &text, &targets));
            let linux_libs = linux_only_libs(&metadata);
            errors.extend(linux_lib_errors(
                root,
                &text,
                &linux_libs,
                crate::accept::LINUX_PORTABLE_STEPS,
            ));
            let x86_roots = x86_only_roots(&metadata, &targets);
            let workflow_path = root.join(".github/workflows/ci.yml");
            let workflow =
                std::fs::read_to_string(&workflow_path).map_err(|source| TestLanesError::Io {
                    path: workflow_path,
                    source,
                })?;
            errors.extend(x86_root_errors(&workflow, &x86_roots));
            let unit_packages = unit_test_packages(&metadata);
            let platform_closure = load_platform_closure(root, &path)?;
            let lib_exempt = lib_exemptions(&metadata);
            let exempt_names: BTreeSet<String> = lib_exempt.keys().cloned().collect();
            errors.extend(unit_test_errors(
                root,
                &text,
                &workflow,
                &unit_packages,
                &platform_closure,
                &exempt_names,
            ));
            let (bound, binding_errors) = contract_test_bindings(root, &targets);
            errors.extend(binding_errors);
            for (contract, binding, target) in &bound {
                if lane_of(&target.lane).is_none_or(|lane| lane.gate == Gate::Manual) {
                    errors.push(format!(
                        "{contract}: binding `{binding}` names test target {}::{}, which no gate runs (lane `{}`)",
                        target.package, target.target, target.lane
                    ));
                }
            }
            if !errors.is_empty() {
                return Err(TestLanesError::Check(errors.join("\n")));
            }
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for target in &targets {
                *counts.entry(target.lane.as_str()).or_default() += 1;
            }
            let summary: Vec<String> = counts
                .iter()
                .map(|(lane, count)| format!("{lane}={count}"))
                .collect();
            writeln!(
                writer,
                "test-lanes: {} test targets, all gated ({}); {} contract bindings name gated test targets; {} Linux-only libs in a Linux gate; {} x86_64-only roots in `{X86_HOST_JOB}`; {} unit-test packages ({} manual lib)",
                targets.len(),
                summary.join(" "),
                bound.len(),
                linux_libs.len(),
                x86_roots.len(),
                unit_packages.len(),
                lib_exempt.len(),
            )
            .map_err(io)?;
            for target in targets.iter().filter(|target| target.lane == "manual") {
                writeln!(
                    writer,
                    "test-lanes: manual (no automated gate) {}::{}: {}",
                    target.package,
                    target.target,
                    target.reason.as_deref().unwrap_or("")
                )
                .map_err(io)?;
            }
            for (package, reason) in &lib_exempt {
                writeln!(
                    writer,
                    "test-lanes: manual lib (no automated gate) {package}: {reason}"
                )
                .map_err(io)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn package(name: &str, tests: &[&str], lanes: Value) -> Value {
        json!({
            "name": name,
            "features": {"default": []},
            "targets": tests.iter().map(|t| json!({"name": t, "kind": ["test"]})).collect::<Vec<_>>(),
            "metadata": {"carrick": {"test-lanes": lanes}},
        })
    }

    #[test]
    fn undeclared_targets_default_to_host_and_star_sets_the_package() {
        let metadata = json!({"packages": [
            package("a", &["one", "two"], json!({})),
            package("b", &["three", "four"], json!({"*": "kvm", "four": "host"})),
        ]});
        let (targets, errors) = resolve(&metadata);
        assert!(errors.is_empty(), "{errors:?}");
        let lanes: Vec<(&str, &str)> = targets
            .iter()
            .map(|t| (t.target.as_str(), t.lane.as_str()))
            .collect();
        assert_eq!(
            lanes,
            [
                ("one", "host"),
                ("two", "host"),
                ("four", "host"),
                ("three", "kvm")
            ]
        );
        assert_eq!(
            lane_args(&targets, "host", "").unwrap_or_default(),
            ["-p a --test one --test two", "-p b --test four"]
        );
    }

    #[test]
    fn stale_names_unknown_lanes_and_reasonless_manual_targets_fail() {
        let metadata = json!({"packages": [package(
            "a",
            &["one", "two"],
            json!({"gone": "host", "one": "nowhere", "two": "manual"}),
        )]});
        let (targets, mut errors) = resolve(&metadata);
        errors.extend(coverage_errors(
            Path::new("."),
            "test:\n    x test-lanes args --lane host\ntest-kvm:\n    x test-lanes args --lane kvm\n",
            &targets,
        ));
        let all = errors.join("\n");
        assert!(all.contains("`gone`, which is not a test target"), "{all}");
        assert!(all.contains("unknown lane `nowhere`"), "{all}");
        assert!(
            all.contains("a::two is in lane `manual` without a `reason`"),
            "{all}"
        );
    }

    #[test]
    fn named_lanes_need_the_exact_package_and_target_on_one_command_line() {
        let metadata = json!({"packages": [package(
            "a",
            &["one", "two"],
            json!({"*": "integration"}),
        )]});
        let (targets, _) = resolve(&metadata);
        let justfile = "test:\n    t test-lanes args --lane host\n\
            test-kvm:\n    t test-lanes args --lane kvm\n\
            test-integration:\n    cargo test -p a \\\n        --test one\n    cargo test -p b --test two\n";
        let errors = coverage_errors(Path::new("."), justfile, &targets);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("a::two"), "{errors:?}");
    }

    #[test]
    fn derived_recipes_must_consume_their_lane() {
        let errors = coverage_errors(Path::new("."), "test:\n    cargo test --lib\n", &[]);
        let all = errors.join("\n");
        assert!(all.contains("recipe `test` does not consume"), "{all}");
        assert!(all.contains("gate recipe `test-kvm` is missing"), "{all}");
    }

    #[test]
    fn platform_features_follow_macos_default_packages_only() {
        let mut runtime = package("runtime", &["loop"], json!({}));
        runtime["features"] = json!({"default": ["platform-macos"]});
        let metadata = json!({"packages": [runtime, package("core", &["x"], json!({}))]});
        let (targets, _) = resolve(&metadata);
        assert_eq!(
            lane_args(
                &targets,
                "host",
                "--no-default-features --features platform-linux"
            )
            .unwrap_or_default(),
            [
                "-p core --test x",
                "-p runtime --test loop --no-default-features --features platform-linux"
            ]
        );
        assert!(matches!(
            lane_args(&targets, "integration", ""),
            Err(TestLanesError::NotDerived(_))
        ));
    }

    /// #1269: an x86_64-only host-lane root must be selected by the x86
    /// job; arm64 host jobs compile it to zero tests. The red case is the
    /// assignment main had: no such job.
    #[test]
    fn x86_only_roots_need_the_x86_host_job() {
        let roots = vec![(
            "carrick-softcpu-x86".to_owned(),
            "softcpu_level0".to_owned(),
            PathBuf::from("crates/carrick-softcpu-x86/tests/softcpu_level0.rs"),
        )];
        let job = |runs_on: &str, run: &str| {
            format!(
                "jobs:\n  x86-host-tests:\n    runs-on: {runs_on}\n    steps:\n      - run: {run}\n"
            )
        };
        let none = "jobs:\n  macos-unit-a:\n    runs-on: macos-15\n";
        assert!(x86_root_errors(none, &roots)[0].contains("no `x86-host-tests` job"));
        let arm = job("ubuntu-24.04-arm", "cargo test -p carrick-softcpu-x86");
        assert!(x86_root_errors(&arm, &roots)[0].contains("ubuntu-latest"));
        let other = job("ubuntu-latest", "cargo test -p carrick-softmmu");
        assert!(
            x86_root_errors(&other, &roots)[0].contains("no `cargo test -p carrick-softcpu-x86`")
        );
        let gated = job(
            "ubuntu-latest",
            "cargo test --locked -p carrick-softcpu-x86 -p carrick-softmmu",
        );
        assert!(x86_root_errors(&gated, &roots).is_empty());
        // The soft carrier needs both Linux and x86_64. Bhyve/NVMM roots
        // remain the responsibility of their respective OS lanes.
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            path
        };
        assert!(root_is_x86_64_only(
            &write("a.rs", "#![cfg(target_arch = \"x86_64\")]\n"),
            false
        ));
        let soft = write(
            "soft.rs",
            "#![cfg(all(target_arch = \"x86_64\", target_os = \"linux\"))]\n",
        );
        assert!(root_is_x86_64_only(&soft, true));
        assert!(!root_is_x86_64_only(&soft, false));
        assert!(!root_is_x86_64_only(
            &write(
                "b.rs",
                "#![cfg(all(target_os = \"freebsd\", target_arch = \"x86_64\"))]\n"
            ),
            false
        ));
        assert!(!root_is_x86_64_only(
            &write("c.rs", "//! portable\n"),
            false
        ));
    }
    #[test]
    fn linux_only_libs_need_a_linux_gate() {
        let temp_dir = tempfile::tempdir().unwrap();
        let lib = |name: &str, head: &str| {
            let src = temp_dir.path().join(format!("{name}.rs"));
            std::fs::write(&src, format!("{head}\n//! doc\npub fn f() {{}}\n")).unwrap();
            json!({
                "name": name,
                "features": {"default": []},
                "targets": [{"name": name, "kind": ["lib"], "src_path": src.to_str().unwrap()}],
            })
        };
        let metadata = json!({"packages": [
            lib("kvm-only", "#![cfg(target_os = \"linux\")]"),
            lib("portable-only", "#![cfg(target_os = \"linux\")]"),
            lib("forgotten", "#![cfg(target_os = \"linux\")]"),
            lib("everywhere", "#![forbid(unsafe_code)]"),
        ]});
        let libs = linux_only_libs(&metadata);
        let names: Vec<&str> = libs.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["forgotten", "kvm-only", "portable-only"]);
        let justfile = "test-kvm:\n    cargo test --locked -p kvm-only --lib\n    cargo test -p forgotten --test x\n";
        let portable = [crate::accept::StepSpec {
            name: "portable-tests",
            program: "cargo",
            args: &["test", "-p", "portable-only"],
            env: &[],
            log_name: "x.log",
        }];
        let errors = linux_lib_errors(Path::new("."), justfile, &libs, &portable);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].starts_with("forgotten: "), "{errors:?}");
    }

    #[test]
    fn bin_target_with_tests_fails() {
        let temp_dir = tempfile::tempdir().unwrap();
        let bin_dir = temp_dir.path().join("src/bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = bin_dir.join("probe.rs");
        std::fs::write(&bin_path, "#[test]\nfn some_test() {}\n").unwrap();
        let metadata = json!({
            "packages": [{
                "name": "my-vmm",
                "features": {"default": []},
                "targets": [
                    {
                        "name": "my_vmm",
                        "kind": ["lib"],
                        "src_path": "src/lib.rs",
                    },
                    {
                        "name": "probe",
                        "kind": ["bin"],
                        "src_path": bin_path.to_str().unwrap(),
                    }
                ],
                "metadata": {"carrick": {"test-lanes": {}}},
            }]
        });
        let (_targets, errors) = resolve(&metadata);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].contains("my-vmm::probe: bin target contains #[test]"),
            "{errors:?}"
        );
    }

    #[test]
    fn contract_test_bindings_reads_toml_arrays_and_rejects_strings() {
        let temp_dir = tempfile::tempdir().unwrap();
        let contracts_dir = temp_dir.path().join("conformance-contracts/contracts");
        std::fs::create_dir_all(&contracts_dir).unwrap();
        std::fs::write(
            contracts_dir.join("valid.toml"),
            r#"
[bindings]
vm_free = [
  "pkg-a::target_one",
  "doctest:pkg-a::target_two::case",
]
embed = [
  "pkg-b::embed_target::{case_a,case_b}",
]

[bindings.unresolved]
docker = "pending oracle"
"#,
        )
        .unwrap();
        let metadata = json!({"packages": [
            package("pkg-a", &["target_one", "target_two"], json!({})),
            package("pkg-b", &["embed_target"], json!({"*": "signed-hvf"})),
        ]});
        let (targets, resolve_errors) = resolve(&metadata);
        assert!(resolve_errors.is_empty(), "{resolve_errors:?}");

        let (bound, binding_errors) = contract_test_bindings(temp_dir.path(), &targets);
        assert!(binding_errors.is_empty(), "{binding_errors:?}");
        let matched: Vec<(&str, &str)> = bound
            .iter()
            .map(|(_, _, t)| (t.package.as_str(), t.target.as_str()))
            .collect();
        assert_eq!(
            matched,
            [
                ("pkg-b", "embed_target"),
                ("pkg-a", "target_one"),
                ("pkg-a", "target_two"),
            ]
        );

        std::fs::write(
            contracts_dir.join("legacy.toml"),
            "[bindings]\nvm_free = \"pkg-a::target_one\"\n",
        )
        .unwrap();
        let (_bound, binding_errors) = contract_test_bindings(temp_dir.path(), &targets);
        assert_eq!(binding_errors.len(), 1, "{binding_errors:?}");
        assert!(
            binding_errors[0].contains("legacy.toml: bindings.vm_free must be a TOML array"),
            "{binding_errors:?}"
        );
    }

    #[test]
    fn unit_tests_outside_every_lane_fail() {
        let temp_dir = tempfile::tempdir().unwrap();
        let src_dir = temp_dir.path().join("demo/src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let lib_path = src_dir.join("lib.rs");
        std::fs::write(&lib_path, "#[test]\nfn unit_case() {}\n").unwrap();
        let mut demo = package("demo", &[], json!({}));
        demo["targets"] = json!([{
            "name": "demo",
            "kind": ["lib"],
            "src_path": lib_path.to_str().unwrap(),
        }]);
        let metadata = json!({"packages": [demo]});
        let packages = unit_test_packages(&metadata);
        assert_eq!(
            packages,
            vec![UnitTestPackage {
                package: "demo".to_owned(),
                src_path: lib_path.clone(),
                has_lib_tests: true,
                bin_targets: Vec::new(),
            }]
        );

        let expected = format!(
            "demo: has lib/bin unit tests ({}) that no lane runs: not in the carrick-cli platform closure, no recipe line `-p demo --lib`, not in ci.yml `x86-host-tests`, and no `lib-lane` manual exemption",
            lib_path.display()
        );
        assert_eq!(
            unit_test_errors(
                temp_dir.path(),
                "",
                "",
                &packages,
                &BTreeSet::new(),
                &BTreeSet::new(),
            ),
            vec![expected]
        );

        let closure = BTreeSet::from(["demo".to_owned()]);
        assert_eq!(
            unit_test_errors(
                temp_dir.path(),
                "",
                "",
                &packages,
                &closure,
                &BTreeSet::new(),
            ),
            Vec::<String>::new()
        );

        let justfile = "test-kvm:\n    cargo test -p demo --lib\n";
        assert_eq!(
            unit_test_errors(
                temp_dir.path(),
                justfile,
                "",
                &packages,
                &BTreeSet::new(),
                &BTreeSet::new(),
            ),
            Vec::<String>::new()
        );

        let workflow = "jobs:\n  x86-host-tests:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test -p demo\n";
        assert_eq!(
            unit_test_errors(
                temp_dir.path(),
                "",
                workflow,
                &packages,
                &BTreeSet::new(),
                &BTreeSet::new(),
            ),
            Vec::<String>::new()
        );

        let exempt = BTreeSet::from(["demo".to_owned()]);
        assert_eq!(
            unit_test_errors(
                temp_dir.path(),
                "",
                "",
                &packages,
                &BTreeSet::new(),
                &exempt,
            ),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_package_without_unit_tests_needs_no_lane() {
        let temp_dir = tempfile::tempdir().unwrap();
        let plain_dir = temp_dir.path().join("plain/src");
        std::fs::create_dir_all(&plain_dir).unwrap();
        let plain_path = plain_dir.join("lib.rs");
        std::fs::write(&plain_path, "pub fn answer() -> u32 { 42 }\n").unwrap();

        let tested_dir = temp_dir.path().join("tested/src");
        std::fs::create_dir_all(&tested_dir).unwrap();
        let tested_path = tested_dir.join("lib.rs");
        std::fs::write(&tested_path, "#[test]\nfn unit_case() {}\n").unwrap();

        let mut plain = package("plain", &[], json!({}));
        plain["targets"] = json!([{
            "name": "plain",
            "kind": ["lib"],
            "src_path": plain_path.to_str().unwrap(),
        }]);
        let mut tested = package("tested", &[], json!({}));
        tested["targets"] = json!([{
            "name": "tested",
            "kind": ["lib"],
            "src_path": tested_path.to_str().unwrap(),
        }]);
        let metadata = json!({"packages": [plain, tested]});
        assert_eq!(
            unit_test_packages(&metadata),
            vec![UnitTestPackage {
                package: "tested".to_owned(),
                src_path: tested_path,
                has_lib_tests: true,
                bin_targets: Vec::new(),
            }]
        );
    }

    #[test]
    fn unit_test_coverage_rejects_comments_non_test_verbs_disqualified_flags_and_bin_only_lib() {
        let temp_dir = tempfile::tempdir().unwrap();
        let lib_dir = temp_dir.path().join("demo/src");
        std::fs::create_dir_all(&lib_dir).unwrap();
        let lib_path = lib_dir.join("lib.rs");
        std::fs::write(&lib_path, "#[test]\nfn unit_case() {}\n").unwrap();

        let bin_dir = temp_dir.path().join("binonly/src");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = bin_dir.join("main.rs");
        std::fs::write(&bin_path, "#[test]\nfn bin_unit_case() {}\n").unwrap();

        let mut demo = package("demo", &[], json!({}));
        demo["targets"] = json!([{
            "name": "demo",
            "kind": ["lib"],
            "src_path": lib_path.to_str().unwrap(),
        }]);
        let mut binonly = package("binonly", &[], json!({}));
        binonly["targets"] = json!([{
            "name": "binonly",
            "kind": ["bin"],
            "src_path": bin_path.to_str().unwrap(),
        }]);
        let metadata = json!({"packages": [demo, binonly]});
        let packages = unit_test_packages(&metadata);
        assert_eq!(
            packages,
            vec![
                UnitTestPackage {
                    package: "binonly".to_owned(),
                    src_path: bin_path.clone(),
                    has_lib_tests: false,
                    bin_targets: vec![("binonly".to_owned(), bin_path)],
                },
                UnitTestPackage {
                    package: "demo".to_owned(),
                    src_path: lib_path,
                    has_lib_tests: true,
                    bin_targets: Vec::new(),
                },
            ]
        );

        let demo_only = &packages[1..2];
        let bin_only = &packages[0..1];
        let wf = |cmd: &str| {
            format!(
                "jobs:\n  x86-host-tests:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          {cmd}\n"
            )
        };

        for bad_just in [
            "test-kvm:\n    # cargo test -p demo --lib\n",
            "test-kvm:\n    cargo build -p demo --lib\n",
            "test-kvm:\n    cargo test -p demo --lib --no-run\n",
            "test-kvm:\n    cargo test -p demo --doc\n",
            "test-kvm:\n    cargo test -p demo --test integration\n",
            "test-kvm:\n    cargo test -p demo --tests\n",
            "test-kvm:\n    cargo test -p demo --lib -- --list\n",
            "test-kvm:\n    cargo test -p demo --lib -- --skip .\n",
            "test-kvm:\n    cargo test -p demo#other --lib\n",
            "test-kvm:\n    cargo test -p demo --lib no_such_test\n",
        ] {
            let errs = unit_test_errors(
                temp_dir.path(),
                bad_just,
                "",
                demo_only,
                &BTreeSet::new(),
                &BTreeSet::new(),
            );
            assert_eq!(errs.len(), 1, "justfile `{bad_just}` must not cover demo");
        }
        for bad_wf in [
            "# cargo test -p demo --lib",
            "cargo build -p demo --lib",
            "cargo test -p demo --no-run",
            "cargo test -p demo --doc",
            "cargo test -p demo --test integration",
            "cargo test -p demo --lib -- --list",
            "cargo test -p demo --lib -- --skip .",
            "cargo test -p demo#other --lib",
            "cargo test -p demo --lib no_such_test",
        ] {
            let errs = unit_test_errors(
                temp_dir.path(),
                "",
                &wf(bad_wf),
                demo_only,
                &BTreeSet::new(),
                &BTreeSet::new(),
            );
            assert_eq!(errs.len(), 1, "workflow `{bad_wf}` must not cover demo");
        }

        assert!(
            unit_test_errors(
                temp_dir.path(),
                "test:\n    cargo test -p demo --lib --tests\n",
                "",
                demo_only,
                &BTreeSet::new(),
                &BTreeSet::new(),
            )
            .is_empty()
        );

        assert_eq!(
            unit_test_errors(
                temp_dir.path(),
                "test:\n    cargo test -p binonly --lib\n",
                &wf("cargo test -p binonly --lib"),
                bin_only,
                &BTreeSet::new(),
                &BTreeSet::new(),
            )
            .len(),
            1
        );
        for good in [
            "cargo test -p binonly --bin binonly",
            "cargo test -p binonly --bins",
            "cargo test -p binonly",
        ] {
            assert!(
                unit_test_errors(
                    temp_dir.path(),
                    &format!("test:\n    {good}\n"),
                    "",
                    bin_only,
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                )
                .is_empty(),
                "expected `{good}` to cover bin-only crate"
            );
        }
    }

    #[test]
    fn unit_test_packages_detects_tokio_and_cfg_attr_tests_and_ignores_comments() {
        assert!(source_has_test_attr("#[test]\nfn a() {}\n"));
        assert!(source_has_test_attr("#[tokio::test]\nasync fn a() {}\n"));
        assert!(source_has_test_attr(
            "#[tokio::test(flavor = \"multi_thread\")]\nasync fn a() {}\n"
        ));
        assert!(source_has_test_attr(
            "#[cfg_attr(not(miri), test)]\nfn a() {}\n"
        ));
        assert!(source_has_test_attr(
            "#[cfg_attr(\n    target_os = \"linux\",\n    tokio::test\n)]\nasync fn a() {}\n"
        ));
        assert!(!source_has_test_attr("// #[test]\nfn a() {}\n"));
        assert!(!source_has_test_attr("pub fn answer() -> u32 { 42 }\n"));
    }

    #[test]
    fn check_run_rejects_uncovered_unit_package() {
        let temp_dir = tempfile::tempdir().unwrap();
        let root = temp_dir.path();
        for (pkg, file, src) in [
            (
                "uncovered-tokio",
                "src/lib.rs",
                "#[tokio::test]\nasync fn unit_case() {}\n",
            ),
            (
                "uncovered-cfg",
                "src/lib.rs",
                "#[cfg_attr(not(miri), test)]\nfn unit_case() {}\n",
            ),
            (
                "uncovered-bin",
                "src/main.rs",
                "#[test]\nfn unit_case() {}\nfn main() {}\n",
            ),
            (
                "uncovered-nested",
                "src/lib.rs",
                "mod suite { mod cases; }\n",
            ),
            (
                "unreachable-x86",
                "src/lib.rs",
                "#![cfg(target_arch = \"x86_64\")]\n#[test]\nfn unit_case() {}\n",
            ),
            (
                "skipped-x86",
                "src/lib.rs",
                "#![cfg(target_arch = \"x86_64\")]\n#[test]\nfn unit_case() {}\n",
            ),
            (
                "early-exit-x86",
                "src/lib.rs",
                "#![cfg(target_arch = \"x86_64\")]\n#[test]\nfn unit_case() {}\n",
            ),
            (
                "quoted-x86",
                "src/lib.rs",
                "#![cfg(target_arch = \"x86_64\")]\n#[test]\nfn unit_case() {}\n",
            ),
        ] {
            let dir = root.join("crates").join(pkg);
            std::fs::create_dir_all(dir.join("src")).unwrap();
            std::fs::write(
                dir.join("Cargo.toml"),
                format!("[package]\nname = \"{pkg}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
            )
            .unwrap();
            std::fs::write(dir.join(file), src).unwrap();
        }
        let nested = root.join("crates/uncovered-nested/src/suite");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("cases.rs"), "#[test]\nfn nested_unit() {}\n").unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/uncovered-tokio\", \"crates/uncovered-cfg\", \"crates/uncovered-bin\", \"crates/uncovered-nested\", \"crates/unreachable-x86\", \"crates/skipped-x86\", \"crates/early-exit-x86\", \"crates/quoted-x86\"]\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join(".github/workflows")).unwrap();
        std::fs::write(
            root.join("justfile"),
            "_platform_crates:\n    @true\n\ntest:\n    x test-lanes args --lane host\n    # cargo test -p uncovered-tokio --lib\n    echo cargo test -p uncovered-tokio --lib\n    true || cargo test -p uncovered-tokio --lib\n    false && cargo test -p uncovered-cfg --lib\n    cargo test -p uncovered-tokio#other --lib\n    cargo build -p uncovered-cfg --lib\n    cargo test -p uncovered-cfg --lib -- --list\n    cargo test -p uncovered-cfg --lib -- --skip .\n    cargo test -p uncovered-bin --lib\n\ntest-kvm:\n    x test-lanes args --lane kvm\n",
        )
        .unwrap();
        std::fs::write(
            root.join(".github/workflows/ci.yml"),
            "jobs:\n  x86-host-tests:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          # cargo test -p uncovered-tokio --lib\n          cargo test -p uncovered-cfg --no-run\n          cargo test -p uncovered-cfg --doc\n          cargo test -p uncovered-bin --lib\n          if false; then\n            cargo test -p unreachable-x86 --lib\n          fi\n      - if: ${{ false }}\n        run: cargo test -p skipped-x86 --lib\n      - run: cargo test -p unreachable-x86 --lib --help\n      - run: cargo test -p quoted-x86 --lib --no-'run'\n      - run: |\n          exit 0\n          cargo test -p early-exit-x86 --lib\n",
        )
        .unwrap();

        let mut out = Vec::new();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut out,
        )
        .expect_err("run(Check) must reject every false-negative coverage case");
        let msg = err.to_string();
        for expected in [
            "uncovered-tokio: has lib/bin unit tests",
            "uncovered-cfg: has lib/bin unit tests",
            "uncovered-bin: has bin `uncovered-bin` unit tests",
            "uncovered-nested: has lib/bin unit tests",
            "unreachable-x86::unreachable_x86: root",
            "skipped-x86::skipped_x86: root",
            "early-exit-x86::early_exit_x86: root",
            "quoted-x86::quoted_x86: root",
        ] {
            assert!(
                msg.contains(expected),
                "missing expected error `{expected}` in:\n{msg}"
            );
        }
    }

    #[test]
    fn check_run_rejects_uncovered_bin_in_lib_plus_bin_and_multi_bin_crates() {
        let temp_dir = tempfile::tempdir().unwrap();
        let root = temp_dir.path();

        // 1. Package with unit tests in BOTH lib and a bin target.
        let both_dir = root.join("crates/both-targets");
        std::fs::create_dir_all(both_dir.join("src")).unwrap();
        std::fs::write(
            both_dir.join("Cargo.toml"),
            "[package]\nname = \"both-targets\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(both_dir.join("src/lib.rs"), "#[test]\nfn lib_unit() {}\n").unwrap();
        std::fs::write(both_dir.join("src/main.rs"), "mod worker;\nfn main() {}\n").unwrap();
        std::fs::write(
            both_dir.join("src/worker.rs"),
            "#[test]\nfn bin_unit() {}\n",
        )
        .unwrap();

        // 2. Bin-only package with two binaries where only `alpha` has unit tests.
        let multi_dir = root.join("crates/multi-bin");
        std::fs::create_dir_all(multi_dir.join("src/bin")).unwrap();
        std::fs::write(
            multi_dir.join("Cargo.toml"),
            "[package]\nname = \"multi-bin\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
             [[bin]]\nname = \"alpha\"\npath = \"src/alpha.rs\"\n\n\
             [[bin]]\nname = \"beta\"\npath = \"src/beta.rs\"\n\n\
             [[bin]]\nname = \"gamma\"\npath = \"src/gamma.rs\"\n\n\
             [[bin]]\nname = \"disabled\"\npath = \"src/bin/disabled.rs\"\ntest = false\n",
        )
        .unwrap();
        std::fs::write(
            multi_dir.join("src/alpha.rs"),
            "#[test]\nfn alpha_unit() {}\nfn main() {}\n",
        )
        .unwrap();
        std::fs::write(multi_dir.join("src/beta.rs"), "fn main() {}\n").unwrap();
        std::fs::write(
            multi_dir.join("src/gamma.rs"),
            "mod checks;\nfn main() {}\n",
        )
        .unwrap();
        std::fs::write(
            multi_dir.join("src/checks.rs"),
            "#[test]\nfn gamma_unit() {}\n",
        )
        .unwrap();
        std::fs::write(
            multi_dir.join("src/bin/disabled.rs"),
            "#[test]\nfn never_built_as_a_test() {}\nfn main() {}\n",
        )
        .unwrap();

        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/both-targets\", \"crates/multi-bin\"]\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join(".github/workflows")).unwrap();
        std::fs::create_dir_all(root.join("conformance-contracts/contracts")).unwrap();
        std::fs::write(
            root.join(".github/workflows/ci.yml"),
            "jobs:\n  x86-host-tests:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          true\n",
        )
        .unwrap();

        // Incomplete coverage: only `--lib` for `both-targets`, wrong `--bin beta` for `multi-bin`.
        std::fs::write(
            root.join("justfile"),
            "_platform_crates:\n    @true\n\ntest:\n    x test-lanes args --lane host\n    cargo test -p both-targets --lib\n    cargo test -p multi-bin --bin beta\n    # Run _test-unit-orphan separately\n    true || cargo test -p multi-bin --bin alpha\n    echo 'before; cargo test -p both-targets --bin both-targets; after'\n    echo \"before && cargo test -p multi-bin --bin alpha && after\"\n    NOTE='x cargo test -p both-targets --bin both-targets y' true\n\n_test-unit-orphan:\n    cargo test -p multi-bin --bin gamma\n\ntest-kvm:\n    x test-lanes args --lane kvm\n",
        )
        .unwrap();
        let mut out = Vec::new();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut out,
        )
        .expect_err("run(Check) must reject uncovered bin targets in lib+bin and multi-bin crates");
        let msg = err.to_string();
        assert!(
            msg.contains("both-targets: has bin `both-targets` unit tests"),
            "expected uncovered bin error for both-targets in:\n{msg}"
        );
        assert!(
            msg.contains("multi-bin: has bin `alpha` unit tests"),
            "expected uncovered bin error for multi-bin alpha in:\n{msg}"
        );
        assert!(
            msg.contains("multi-bin: has bin `gamma` unit tests"),
            "named bin root and unused recipe must not hide gamma in:\n{msg}"
        );

        std::fs::write(
            root.join("justfile"),
            "_platform_crates:\n    @true\n\ntest:\n    x test-lanes args --lane host\n    cargo test -p both-targets --lib --bin both-targets\n    cargo test -p multi-bin --bin alpha no_such_test\n\ntest-kvm:\n    x test-lanes args --lane kvm\n",
        )
        .unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("a filtered bin command leaves alpha_unit unexecuted");
        assert!(
            err.to_string()
                .contains("multi-bin: has bin `alpha` unit tests"),
            "{err}"
        );

        // Complete coverage: add `--bin both-targets` and `--bin alpha` -> check passes.
        std::fs::write(
            root.join("justfile"),
            "_platform_crates:\n    @true\n\ntest:\n    x test-lanes args --lane host\n    cargo test -p both-targets --lib --bin both-targets\n    cargo test -p multi-bin --bin alpha --bin gamma\n\ntest-kvm:\n    x test-lanes args --lane kvm\n",
        )
        .unwrap();
        let mut out = Vec::new();
        run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut out,
        )
        .expect("run(Check) must pass when both bins are covered");
    }

    #[test]
    fn check_run_includes_linux_platform_units_from_a_macos_style_closure() {
        let temp_dir = tempfile::tempdir().unwrap();
        let root = temp_dir.path();
        let cli = root.join("crates/carrick-cli");
        let linux = root.join("crates/carrick-host-linux");
        let arm_linux = root.join("crates/carrick-arm-linux");
        std::fs::create_dir_all(cli.join("src")).unwrap();
        std::fs::create_dir_all(linux.join("src")).unwrap();
        std::fs::create_dir_all(arm_linux.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/carrick-cli\", \"crates/carrick-host-linux\", \"crates/carrick-arm-linux\"]\n",
        )
        .unwrap();
        std::fs::write(
            cli.join("Cargo.toml"),
            "[package]\nname = \"carrick-cli\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
             [features]\nsyscall-shim = []\nplatform-linux = []\n\
             [target.'cfg(target_os = \"linux\")'.dependencies]\ncarrick-host-linux = { path = \"../carrick-host-linux\" }\n\
             [target.'cfg(all(target_os = \"linux\", target_arch = \"aarch64\"))'.dependencies]\ncarrick-arm-linux = { path = \"../carrick-arm-linux\" }\n\
             [[bin]]\nname = \"hidden\"\npath = \"src/hidden.rs\"\n",
        )
        .unwrap();
        std::fs::write(cli.join("src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(
            cli.join("src/hidden.rs"),
            "#[test]\nfn hidden_unit() {}\nfn main() {}\n",
        )
        .unwrap();
        std::fs::write(
            linux.join("Cargo.toml"),
            "[package]\nname = \"carrick-host-linux\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(linux.join("src/lib.rs"), "#[test]\nfn linux_unit() {}\n").unwrap();
        std::fs::write(
            arm_linux.join("Cargo.toml"),
            "[package]\nname = \"carrick-arm-linux\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            arm_linux.join("src/lib.rs"),
            "#[test]\nfn arm_linux_unit() {}\n",
        )
        .unwrap();
        std::fs::create_dir_all(root.join(".github/workflows")).unwrap();
        std::fs::create_dir_all(root.join("conformance-contracts/contracts")).unwrap();
        std::fs::write(root.join(".github/workflows/ci.yml"), "jobs: {}\n").unwrap();
        // This is the macOS shape: the host's `_platform_crates` reports only
        // carrick-cli, while the Linux CI lane still tests its Linux closure.
        std::fs::write(
            root.join("justfile"),
            "_platform_crates:\n    #!/usr/bin/env bash\n    set -euo pipefail\n    pkgs=\"$(cargo tree --locked -p carrick-cli --prefix none | grep -oE '^carrick-[a-z0-9-]+' | sort -u | sed 's/^/-p /' | tr '\\n' ' ')\"\n    printf '%s\\n' \"$pkgs\"\n\n\
             test:\n    x test-lanes args --lane host\n\n\
             _test-unit-workspace:\n    pkgs=\"$(just --justfile {{justfile()}} _platform_crates | sed -E 's/-p carrick-(cli|runtime|host) //g')\"\n    cargo test $pkgs --lib --bins\n    cargo test --workspace --exclude carrick-cli --lib --bins\n\n\
             test-kvm:\n    x test-lanes args --lane kvm\n",
        )
        .unwrap();
        let lock = std::process::Command::new("cargo")
            .current_dir(root)
            .args(["generate-lockfile", "--offline"])
            .output()
            .unwrap();
        assert!(
            lock.status.success(),
            "generate fixture lockfile: {}",
            String::from_utf8_lossy(&lock.stderr)
        );
        let mut out = Vec::new();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut out,
        )
        .expect_err("a CLI bin excluded from the workspace shard needs its own lane");
        assert!(
            err.to_string()
                .contains("carrick-cli: has bin `hidden` unit tests"),
            "{err}"
        );
        let covered_justfile = "_platform_crates:\n    #!/usr/bin/env bash\n    set -euo pipefail\n    pkgs=\"$(cargo tree --locked -p carrick-cli --prefix none | grep -oE '^carrick-[a-z0-9-]+' | sort -u | sed 's/^/-p /' | tr '\\n' ' ')\"\n    printf '%s\\n' \"$pkgs\"\n\n\
             test:\n    x test-lanes args --lane host\n    cargo test -p carrick-cli --bin hidden\n\n\
             _test-unit-workspace:\n    pkgs=\"$(just --justfile {{justfile()}} _platform_crates | sed -E 's/-p carrick-(cli|runtime|host) //g')\"\n    cargo test $pkgs --lib --bins\n    cargo test --workspace --exclude carrick-cli --lib --bins\n\n\
             test-kvm:\n    x test-lanes args --lane kvm\n";
        std::fs::write(root.join("justfile"), covered_justfile).unwrap();
        let mut out = Vec::new();
        run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut out,
        )
        .expect("both Linux platform closures and the explicit CLI bin are covered");

        std::fs::write(
            root.join("justfile"),
            covered_justfile.replace(
                "| sort -u | sed 's/^/-p /'",
                "| grep -v carrick-arm-linux | sort -u | sed 's/^/-p /'",
            ),
        )
        .unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("_platform_crates must not silently filter a Linux package");
        assert!(err.to_string().contains("full package set"), "{err}");

        std::fs::write(
            root.join("justfile"),
            covered_justfile.replace(
                "s/-p carrick-(cli|runtime|host) //g",
                "s/-p carrick-(cli|runtime|host|arm-linux) //g",
            ),
        )
        .unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("a filtered Linux package must not inherit closure coverage");
        assert!(err.to_string().contains("derive $pkgs"), "{err}");

        std::fs::write(
            root.join("justfile"),
            covered_justfile.replace(
                "cargo test $pkgs --lib --bins",
                "cargo test $pkgs --no-run --lib --bins",
            ),
        )
        .unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("a build-only Linux command runs no unit tests");
        assert!(err.to_string().contains("linux=false"), "{err}");

        std::fs::write(
            root.join("justfile"),
            covered_justfile.replace(
                "cargo test $pkgs --lib --bins",
                "cargo test $pkgs --no-'run' --lib --bins",
            ),
        )
        .unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("a shell-quoted build-only option runs no Linux tests");
        assert!(err.to_string().contains("linux=false"), "{err}");

        std::fs::write(
            root.join("justfile"),
            covered_justfile.replace(
                "cargo test $pkgs --lib --bins",
                "cargo test $pkgs --help --lib --bins",
            ),
        )
        .unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("Cargo help mode runs no Linux unit tests");
        assert!(err.to_string().contains("linux=false"), "{err}");

        std::fs::write(
            root.join("justfile"),
            covered_justfile.replace(
                "cargo test $pkgs --lib --bins",
                "cargo test $pkgs --help --lib --bins -- --skip serial_host\n    cargo test $pkgs --lib --bins serial_host",
            ),
        )
        .unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("a help-only nonserial half cannot complete the split shard");
        assert!(err.to_string().contains("linux=false"), "{err}");

        std::fs::write(
            root.join("justfile"),
            covered_justfile.replace(
                "cargo test $pkgs --lib --bins",
                "cargo test $pkgs --lib --bins no_such_test -- --skip serial_host\n    cargo test $pkgs --lib --bins serial_host",
            ),
        )
        .unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("a filtered nonserial half cannot complete the split shard");
        assert!(err.to_string().contains("linux=false"), "{err}");

        std::fs::write(
            root.join("justfile"),
            covered_justfile.replace(
                "cargo test $pkgs --lib --bins",
                "exec cargo test $pkgs --lib --bins -- --skip serial_host\n    cargo test $pkgs --lib --bins serial_host",
            ),
        )
        .unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("an exec nonserial pass prevents the serial pass from running");
        assert!(err.to_string().contains("shell terminal command"), "{err}");

        std::fs::write(
            root.join("justfile"),
            covered_justfile.replace(
                "cargo test $pkgs --lib --bins",
                "cargo test $pkgs --lib --bins -- --skip serial_host\n    exit;\n    cargo test $pkgs --lib --bins serial_host",
            ),
        )
        .unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("exit punctuation still prevents the serial pass");
        assert!(err.to_string().contains("shell terminal command"), "{err}");

        std::fs::write(
            root.join("justfile"),
            covered_justfile.replace(
                "cargo test $pkgs --lib --bins",
                "cargo test $pkgs --lib --bins serial_host",
            ),
        )
        .unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("the serial-only shard does not cover ordinary unit tests");
        assert!(err.to_string().contains("linux=false"), "{err}");

        std::fs::write(
            root.join("justfile"),
            covered_justfile.replace(
                "cargo test $pkgs --lib --bins",
                "cargo test $pkgs --lib --bins -- --skip serial_host --list\n    cargo test $pkgs --lib --bins serial_host",
            ),
        )
        .unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("a listing pass plus a serial-only pass misses ordinary tests");
        assert!(err.to_string().contains("linux=false"), "{err}");

        std::fs::write(
            root.join("justfile"),
            covered_justfile.replace(
                "cargo test $pkgs --lib --bins",
                "true || cargo test $pkgs --lib --bins",
            ),
        )
        .unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("an unreachable Linux command runs no unit tests");
        assert!(err.to_string().contains("linux=false"), "{err}");

        std::fs::write(
            root.join("justfile"),
            covered_justfile.replace("    cargo test $pkgs --lib --bins\n", ""),
        )
        .unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("a dependency tree without a Linux test command runs no unit tests");
        assert!(err.to_string().contains("linux=false"), "{err}");
        std::fs::write(root.join("justfile"), covered_justfile).unwrap();

        std::fs::remove_file(root.join("Cargo.lock")).unwrap();
        let err = run(
            root,
            TestLanesArgs {
                metadata: None,
                action: TestLanesAction::Check {
                    justfile: PathBuf::from("justfile"),
                },
            },
            &mut Vec::new(),
        )
        .expect_err("failed target discovery must not silently skip a CI closure");
        assert!(
            err.to_string().contains("just _platform_crates failed"),
            "{err}"
        );
    }

    #[test]
    fn lib_exemption_needs_manual_and_a_reason() {
        let expected =
            "demo: lib-lane must be { lane = \"manual\", reason } with a non-empty reason";
        let with_lib_lane = |lib: Value| {
            let mut demo = package("demo", &[], json!({}));
            demo["metadata"]["carrick"]["lib-lane"] = lib;
            json!({"packages": [demo]})
        };
        let empty_reason = with_lib_lane(json!({"lane": "manual", "reason": ""}));
        assert_eq!(resolve(&empty_reason).1, vec![expected]);

        let wrong_lane = with_lib_lane(json!({"lane": "host", "reason": "needs hardware"}));
        assert_eq!(resolve(&wrong_lane).1, vec![expected]);

        let valid = with_lib_lane(json!({"lane": "manual", "reason": "FreeBSD only"}));
        let (targets, errors) = resolve(&valid);
        assert_eq!(errors, Vec::<String>::new());
        assert_eq!(targets, Vec::<TestTarget>::new());
        assert_eq!(
            lib_exemptions(&valid),
            BTreeMap::from([("demo".to_owned(), "FreeBSD only".to_owned())])
        );

        // The receipt gate reads candidate metadata with the baseline's
        // xtask: an exemption inside `test-lanes` must stay an error there.
        let in_test_lanes = json!({"packages": [package(
            "demo",
            &[],
            json!({"lib": {"lane": "manual", "reason": "FreeBSD only"}}),
        )]});
        assert_eq!(
            resolve(&in_test_lanes).1,
            vec!["demo: test-lanes names `lib`, which is not a test target of the package"]
        );
    }
}

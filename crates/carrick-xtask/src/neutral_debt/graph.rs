//! Layer 1 of the neutral-debt ratchet (#3734): the hard boundary, read from
//! what Cargo and rustc themselves resolve, never from a hand parser.
//!
//! - [`Graph`] is `cargo metadata` over all targets, all platforms and all
//!   features: the resolved graph after `workspace = true`, renames,
//!   `[patch]`, `[replace]`, target tables and either table spelling. A
//!   neutral crate with no edge onto the personality cannot name it, so the
//!   edges and the reach behind them are the boundary.
//! - [`loads`] is the compiler's own dep-info (`.d`) for every unit of a
//!   `cargo check --workspace --all-targets`: every file rustc read, whatever
//!   the syntax that made it read it (`mod`, `#[path]`, `include!` under any
//!   name, a symlink, a build script's `OUT_DIR`). A file outside the crate's
//!   own directory must be listed in the policy file.

use super::{Counts, Family, Policy};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Deserialize)]
struct Metadata {
    packages: Vec<Package>,
    workspace_members: Vec<String>,
    resolve: Option<Resolve>,
    target_directory: PathBuf,
}

#[derive(Debug, Deserialize)]
struct Package {
    name: String,
    id: String,
    source: Option<String>,
    manifest_path: PathBuf,
    targets: Vec<Target>,
}

#[derive(Debug, Deserialize)]
struct Target {
    kind: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Resolve {
    nodes: Vec<Node>,
}

#[derive(Debug, Deserialize)]
struct Node {
    id: String,
    deps: Vec<NodeDep>,
}

#[derive(Debug, Deserialize)]
struct NodeDep {
    pkg: String,
    dep_kinds: Vec<DepKind>,
}

#[derive(Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Clone)]
struct DepKind {
    kind: Option<String>,
    target: Option<String>,
}

/// The resolved workspace graph of one tree.
pub(super) struct Graph {
    metadata: Metadata,
    root: PathBuf,
}

fn cargo(root: &Path) -> Command {
    let mut command = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    command.current_dir(root);
    // Not `--locked`: the lock file's freshness is the `--locked` build
    // gates' to judge, and the graph is resolved from the manifests either
    // way. A fixture workspace has no lock file at all.
    command
}

impl Graph {
    /// `cargo metadata` for the tree at `root`: no platform filter and every
    /// feature, so an optional or target-specific edge is an edge.
    pub(super) fn of(root: &Path) -> Result<Self, String> {
        let output = cargo(root)
            .args(["metadata", "--format-version", "1", "--all-features"])
            .output()
            .map_err(|error| format!("neutral debt: cargo metadata: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "neutral debt: cargo metadata failed in {}; the graph cannot be read:\n{}",
                root.display(),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let metadata: Metadata = serde_json::from_slice(&output.stdout)
            .map_err(|error| format!("neutral debt: cargo metadata: {error}"))?;
        if metadata.resolve.is_none() || metadata.workspace_members.is_empty() {
            return Err("neutral debt: cargo metadata resolved no workspace".to_owned());
        }
        Ok(Self {
            metadata,
            root: fs::canonicalize(root).map_err(|error| error.to_string())?,
        })
    }

    fn package(&self, id: &str) -> Option<&Package> {
        self.metadata
            .packages
            .iter()
            .find(|package| package.id == id)
    }

    fn is_member(&self, id: &str) -> bool {
        self.metadata
            .workspace_members
            .iter()
            .any(|member| member == id)
    }

    /// Workspace member names.
    pub(super) fn members(&self) -> BTreeSet<String> {
        self.metadata
            .workspace_members
            .iter()
            .filter_map(|id| self.package(id))
            .map(|package| package.name.clone())
            .collect()
    }

    /// Members whose directory is not `<root>/crates/<dir>`. Cargo makes a
    /// path dependency inside the workspace root a member wherever it sits,
    /// and the source census reads only `crates/`.
    pub(super) fn members_outside_crates(&self) -> Vec<String> {
        let crates = self.root.join("crates");
        self.member_directories()
            .into_iter()
            .filter(|(_, directory)| directory.parent() != Some(crates.as_path()))
            .map(|(name, directory)| format!("{name} ({})", directory.display()))
            .collect()
    }

    /// Each member's own directory, canonical.
    fn member_directories(&self) -> BTreeMap<String, PathBuf> {
        self.metadata
            .workspace_members
            .iter()
            .filter_map(|id| self.package(id))
            .filter_map(|package| {
                let directory = package.manifest_path.parent()?;
                Some((
                    package.name.clone(),
                    fs::canonicalize(directory).unwrap_or_else(|_| directory.to_path_buf()),
                ))
            })
            .collect()
    }

    /// The layer-1 counters, per member that is not on the personality side:
    ///
    /// - `personality_edge`: one per resolved (dependency, kind, target)
    ///   onto a personality crate or a binder;
    /// - `personality_reach`: one per resolved (dependency, kind, target)
    ///   whose dependency is one of those or ships one through its
    ///   normal/build closure;
    /// - `codegen_edge`: one per edge onto a local (path or git) proc-macro,
    ///   whose output no source census can read;
    /// - `external_crate`: one per edge onto a local package that is not a
    ///   workspace member, whose sources the census does not read.
    ///
    /// A self edge (a crate's dev-dependency on itself for its test
    /// features) adds no reach: the crate is already counted as itself.
    pub(super) fn counts(&self, policy: &Policy) -> Counts {
        let resolve = self
            .metadata
            .resolve
            .as_ref()
            .expect("checked in Graph::of");
        let name_of = |id: &str| self.package(id).map(|package| package.name.as_str());
        let mut shipped: BTreeSet<&str> = BTreeSet::new();
        loop {
            let before = shipped.len();
            for node in &resolve.nodes {
                let ships = name_of(&node.id).is_some_and(|name| policy.personality_exempt(name))
                    || node.deps.iter().any(|dep| {
                        dep.pkg != node.id
                            && shipped.contains(dep.pkg.as_str())
                            && dep
                                .dep_kinds
                                .iter()
                                .any(|kind| kind.kind.as_deref() != Some("dev"))
                    });
                if ships {
                    shipped.insert(&node.id);
                }
            }
            if shipped.len() == before {
                break;
            }
        }
        let mut counts = Counts::new();
        for node in &resolve.nodes {
            if !self.is_member(&node.id) {
                continue;
            }
            let Some(name) = name_of(&node.id) else {
                continue;
            };
            if policy.personality_exempt(name) {
                continue;
            }
            let mut tally: BTreeMap<Family, u64> = BTreeMap::new();
            for dep in node.deps.iter().filter(|dep| dep.pkg != node.id) {
                let Some(package) = self.package(&dep.pkg) else {
                    continue;
                };
                let kinds = dep.dep_kinds.len() as u64;
                let local = package
                    .source
                    .as_deref()
                    .is_none_or(|source| !source.starts_with("registry+"));
                if policy.personality_exempt(&package.name) {
                    *tally.entry(Family::PersonalityEdge).or_default() += kinds;
                }
                if shipped.contains(dep.pkg.as_str()) {
                    *tally.entry(Family::PersonalityReach).or_default() += kinds;
                }
                if local
                    && package
                        .targets
                        .iter()
                        .any(|target| target.kind.iter().any(|kind| kind == "proc-macro"))
                {
                    *tally.entry(Family::CodegenEdge).or_default() += kinds;
                }
                if package.source.is_none() && !self.is_member(&dep.pkg) {
                    *tally.entry(Family::ExternalCrate).or_default() += kinds;
                }
            }
            for (family, count) in tally {
                counts.insert((family, name.to_owned()), count);
            }
        }
        counts
    }
}

/// One file a member's units read from outside its own directory, as the
/// policy file names it: relative to the repository root, or under the
/// member's build-script output as `$OUT_DIR/<path>`.
pub(super) type Load = (String, String);

/// Unescape one dep-info path (`\ ` is a space, `\\` a backslash).
fn dep_info_paths(text: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        // `target: dep dep ...`; the target itself is the `.d` or the
        // artifact, and each dependency repeats as its own empty rule.
        let mut current = String::new();
        let mut chars = line.chars().peekable();
        let mut after_colon = false;
        while let Some(character) = chars.next() {
            match character {
                '\\' => {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                }
                ':' if !after_colon && chars.peek().is_none_or(|next| *next == ' ') => {
                    current.clear();
                    after_colon = true;
                }
                ' ' => {
                    if after_colon && !current.is_empty() {
                        paths.push(std::mem::take(&mut current));
                    }
                    current.clear();
                }
                other => current.push(other),
            }
        }
        if after_colon && !current.is_empty() {
            paths.push(current);
        }
    }
    paths
}

/// The `.d` rustc wrote beside an artifact: `libname-hash.rmeta`,
/// `name-hash` (a check-mode test or binary) and a build script's
/// `build_script_build-hash` all share the `name-hash` stem.
fn dep_info_of(artifact: &Path) -> Option<PathBuf> {
    let directory = artifact.parent()?;
    let stem = artifact.file_stem()?.to_str()?;
    let stem = stem
        .strip_prefix("lib")
        .filter(|_| artifact.extension().is_some())
        .unwrap_or(stem);
    let candidate = directory.join(format!("{stem}.d"));
    candidate.is_file().then_some(candidate)
}

#[derive(Debug, Deserialize)]
struct Message {
    reason: String,
    package_id: Option<String>,
    #[serde(default)]
    filenames: Vec<PathBuf>,
    out_dir: Option<PathBuf>,
}

/// What the compiler read, per member.
pub(super) struct Loads {
    /// Every file outside its reader's own directory.
    pub(super) outside: BTreeSet<Load>,
    /// Members with no compiled unit on this host: their loads are unseen.
    pub(super) unbuilt: BTreeSet<String>,
}

/// The dep-info and build-script output directories of one `cargo check`.
#[derive(Default)]
struct Pass {
    dep_infos: Vec<(String, PathBuf)>,
    out_dirs: BTreeMap<String, Vec<PathBuf>>,
    stderr: String,
}

/// A target directory of this checkout's own. Cargo names a member's units
/// by a hash relative to the workspace root, so two checkouts of one tree
/// sharing a `CARGO_TARGET_DIR` write the same `.d` files, and one run could
/// read the other's.
fn own_target_directory(graph: &Graph) -> PathBuf {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(graph.root.as_os_str().as_encoded_bytes());
    let key: String = digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    graph
        .metadata
        .target_directory
        .join("neutral-debt")
        .join(key)
}

fn check_pass(root: &Path, graph: &Graph, selection: &[String]) -> Result<Pass, String> {
    let output = cargo(root)
        .args([
            "check",
            "--all-targets",
            "--keep-going",
            "--message-format=json",
        ])
        .arg("--target-dir")
        .arg(own_target_directory(graph))
        .args(selection)
        .output()
        .map_err(|error| format!("neutral debt: cargo check: {error}"))?;
    let ids: BTreeMap<&str, &str> = graph
        .metadata
        .packages
        .iter()
        .filter(|package| graph.is_member(&package.id))
        .map(|package| (package.id.as_str(), package.name.as_str()))
        .collect();
    let mut pass = Pass {
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        ..Pass::default()
    };
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Ok(message) = serde_json::from_str::<Message>(line) else {
            continue;
        };
        let Some(name) = message.package_id.as_deref().and_then(|id| ids.get(id)) else {
            continue;
        };
        match message.reason.as_str() {
            "compiler-artifact" => {
                for artifact in &message.filenames {
                    if let Some(dep_info) = dep_info_of(artifact) {
                        pass.dep_infos.push(((*name).to_owned(), dep_info));
                    }
                }
            }
            "build-script-executed" => {
                if let Some(out_dir) = message.out_dir {
                    pass.out_dirs
                        .entry((*name).to_owned())
                        .or_default()
                        .push(fs::canonicalize(&out_dir).unwrap_or(out_dir));
                }
            }
            _ => {}
        }
    }
    Ok(pass)
}

/// Run `cargo check --workspace --all-targets` at `root` (default features,
/// the gate host's target) and read the dep-info of every unit, fresh or
/// rebuilt. `--keep-going`, so a member the host cannot build is reported
/// rather than hiding the rest. Members that did not build then get a second
/// pass with the gate host's platform features (`gate_host_features`, the
/// features `just check-linux` and the Linux lanes build with), since their
/// defaults select a backend the host lacks.
pub(super) fn loads(root: &Path, graph: &Graph, features: &[String]) -> Result<Loads, String> {
    let directories = graph.member_directories();
    let mut pass = check_pass(root, graph, &["--workspace".to_owned()])?;
    let missing = |pass: &Pass| -> Vec<String> {
        let built: BTreeSet<&String> = pass.dep_infos.iter().map(|(name, _)| name).collect();
        directories
            .keys()
            .filter(|name| !built.contains(name))
            .cloned()
            .collect()
    };
    let first_missing = missing(&pass);
    if !first_missing.is_empty() && !features.is_empty() {
        let mut selection: Vec<String> = first_missing
            .iter()
            .flat_map(|name| ["-p".to_owned(), name.clone()])
            .collect();
        selection.extend([
            "--no-default-features".to_owned(),
            "--features".to_owned(),
            features.join(","),
        ]);
        let second = check_pass(root, graph, &selection)?;
        pass.dep_infos.extend(second.dep_infos);
        for (name, out_dirs) in second.out_dirs {
            pass.out_dirs.entry(name).or_default().extend(out_dirs);
        }
        pass.stderr.push_str(&second.stderr);
    }
    let Pass {
        dep_infos,
        out_dirs,
        stderr,
    } = pass;
    let built: BTreeSet<String> = dep_infos.iter().map(|(name, _)| name.clone()).collect();
    let unbuilt: BTreeSet<String> = directories
        .keys()
        .filter(|name| !built.contains(*name))
        .cloned()
        .collect();
    let target = fs::canonicalize(&graph.metadata.target_directory)
        .unwrap_or_else(|_| graph.metadata.target_directory.clone());
    let mut outside = BTreeSet::new();
    for (name, dep_info) in dep_infos {
        let text = fs::read_to_string(&dep_info)
            .map_err(|error| format!("{}: {error}", dep_info.display()))?;
        let own = &directories[&name];
        for path in dep_info_paths(&text) {
            let path = graph.root.join(path);
            // Symlinks resolve: a file is where it really is.
            let real = fs::canonicalize(&path).unwrap_or(path);
            if real == dep_info {
                continue;
            }
            // A member's own file is one inside its directory and outside
            // the target directory. (A member nested in another member's
            // directory is outside `crates/<dir>` and already refused.)
            if real.starts_with(own) && !real.starts_with(&target) {
                continue;
            }
            let shown = match out_dirs
                .get(&name)
                .into_iter()
                .flatten()
                .find_map(|out_dir| real.strip_prefix(out_dir).ok())
            {
                Some(relative) => format!("$OUT_DIR/{}", relative.display()),
                None => match real.strip_prefix(&graph.root) {
                    Ok(relative) => relative.display().to_string(),
                    Err(_) => real.display().to_string(),
                },
            };
            outside.insert((name.clone(), shown));
        }
    }
    if outside.is_empty() && built.is_empty() {
        return Err(format!(
            "neutral debt: cargo check compiled no workspace unit; the loads cannot be read:\n{}",
            stderr
        ));
    }
    Ok(Loads { outside, unbuilt })
}

#[cfg(test)]
mod tests {
    use super::dep_info_paths;

    #[test]
    fn dep_info_paths_unescape_and_skip_env_lines() {
        let text = "/t/deps/a-1.d: src/lib.rs src/with\\ space.rs ../x.rs\n\nsrc/lib.rs:\nsrc/with\\ space.rs:\n../x.rs:\n\n# env-dep:OUT_DIR=/t/out\n";
        let paths = dep_info_paths(text);
        assert_eq!(
            paths,
            ["src/lib.rs", "src/with space.rs", "../x.rs"],
            "{paths:?}"
        );
    }
}

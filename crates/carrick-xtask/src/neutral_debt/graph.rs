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

use super::{Family, Item, Items, Policy};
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

impl Package {
    /// A path or git package: its sources are not a registry's.
    fn is_local(&self) -> bool {
        self.source
            .as_deref()
            .is_none_or(|source| !source.starts_with("registry+"))
    }

    fn is_proc_macro(&self) -> bool {
        self.targets
            .iter()
            .any(|target| target.kind.iter().any(|kind| kind == "proc-macro"))
    }
}

#[derive(Debug, Deserialize)]
struct Target {
    kind: Vec<String>,
    name: String,
    #[serde(default)]
    test: bool,
    #[serde(default, rename = "required-features")]
    required_features: Vec<String>,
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
    resolve: Resolve,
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
        let mut metadata: Metadata = serde_json::from_slice(&output.stdout)
            .map_err(|error| format!("neutral debt: cargo metadata: {error}"))?;
        let resolve = metadata
            .resolve
            .take()
            .filter(|_| !metadata.workspace_members.is_empty())
            .ok_or_else(|| "neutral debt: cargo metadata resolved no workspace".to_owned())?;
        Ok(Self {
            metadata,
            resolve,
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

    /// Each member's directory relative to the workspace root: the
    /// package identity a rename of the package cannot change.
    pub(super) fn member_identities(&self) -> BTreeMap<String, String> {
        self.member_directories()
            .into_iter()
            .map(|(name, directory)| {
                let relative = directory
                    .strip_prefix(&self.root)
                    .map_or_else(|_| directory.clone(), Path::to_path_buf);
                (name, relative.display().to_string())
            })
            .collect()
    }

    /// Every non-member package reachable from `start` through non-member
    /// packages, `start` included when it is not a member. Members end the
    /// walk: what they reach is counted against them.
    fn non_member_closure<'a>(&'a self, start: &'a str) -> BTreeSet<&'a str> {
        let mut seen = BTreeSet::new();
        let mut stack = vec![start];
        while let Some(id) = stack.pop() {
            if self.is_member(id) || !seen.insert(id) {
                continue;
            }
            if let Some(node) = self.resolve.nodes.iter().find(|node| node.id == id) {
                stack.extend(node.deps.iter().map(|dep| dep.pkg.as_str()));
            }
        }
        seen
    }

    /// The layer-1 items, per member that is not on the personality side,
    /// each keyed by what it reaches and by the edge's kind (normal, dev or
    /// build) and target, so promoting a dev edge to a normal one, or
    /// swapping one edge for another, is a new item:
    ///
    /// - `personality_edge`: one per resolved (dependency, kind, target)
    ///   onto a personality crate or a binder;
    /// - `personality_reach`: one per resolved (dependency, kind, target)
    ///   whose dependency is one of those or ships one through its
    ///   normal/build closure;
    /// - `codegen_edge`: one per local (path or git) proc-macro an edge
    ///   reaches directly or through non-member packages, whose output no
    ///   source census can read;
    /// - `external_crate`: one per local (path or git) package that is not a
    ///   workspace member, reached directly or through other non-members,
    ///   whose sources the census does not read.
    ///
    /// A self edge (a crate's dev-dependency on itself for its test
    /// features) adds no reach: the crate is already counted as itself.
    pub(super) fn items(&self, policy: &Policy) -> Items {
        let resolve = &self.resolve;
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
        let mut items = Items::new();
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
            let mut add = |family: Family, subject: &str, via: Option<&str>, kind: &DepKind| {
                items
                    .entry((family, name.to_owned()))
                    .or_default()
                    .insert(Item::edge(
                        subject,
                        via,
                        kind.kind.as_deref(),
                        kind.target.as_deref(),
                    ));
            };
            for dep in node.deps.iter().filter(|dep| dep.pkg != node.id) {
                let Some(package) = self.package(&dep.pkg) else {
                    continue;
                };
                for kind in &dep.dep_kinds {
                    if policy.personality_exempt(&package.name) {
                        add(Family::PersonalityEdge, &package.name, None, kind);
                    }
                    if shipped.contains(dep.pkg.as_str()) {
                        add(Family::PersonalityReach, &package.name, None, kind);
                    }
                    if self.is_member(&dep.pkg) && package.is_local() && package.is_proc_macro() {
                        add(Family::CodegenEdge, &package.name, None, kind);
                    }
                    for reached in self.non_member_closure(&dep.pkg) {
                        let Some(reached) =
                            self.package(reached).filter(|reached| reached.is_local())
                        else {
                            continue;
                        };
                        let via = (reached.id != dep.pkg).then_some(package.name.as_str());
                        add(Family::ExternalCrate, &reached.name, via, kind);
                        if reached.is_proc_macro() {
                            add(Family::CodegenEdge, &reached.name, via, kind);
                        }
                    }
                }
            }
        }
        items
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

/// The `.d` files rustc wrote for one compiled unit. A library or test
/// unit's `libname-hash.rmeta` (or `name-hash`) sits beside `name-hash.d`.
/// A build script is linked in a directory of its own,
/// `build/<package>-<hash>/`, where Cargo names the artifact
/// `build-script-build` (or after a custom `build = "..."`) and rustc wrote
/// `build_script_<name>-<hash>.d`: every `.d` in that directory is the build
/// script's.
fn dep_info_of(artifact: &Path, build_script: bool) -> Vec<PathBuf> {
    let Some(directory) = artifact.parent() else {
        return Vec::new();
    };
    if build_script {
        let mut found: Vec<PathBuf> = fs::read_dir(directory)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "d"))
            .collect();
        found.sort();
        return found;
    }
    let Some(stem) = artifact.file_stem().and_then(|stem| stem.to_str()) else {
        return Vec::new();
    };
    let stem = stem
        .strip_prefix("lib")
        .filter(|_| artifact.extension().is_some())
        .unwrap_or(stem);
    let candidate = directory.join(format!("{stem}.d"));
    if candidate.is_file() {
        vec![candidate]
    } else {
        Vec::new()
    }
}

#[derive(Debug, Deserialize)]
struct Message {
    reason: String,
    package_id: Option<String>,
    #[serde(default)]
    filenames: Vec<PathBuf>,
    out_dir: Option<PathBuf>,
    target: Option<MessageTarget>,
    profile: Option<Profile>,
    #[serde(default)]
    features: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct MessageTarget {
    kind: Vec<String>,
    name: String,
}

#[derive(Debug, Deserialize)]
struct Profile {
    test: bool,
}

/// One compiled unit of a target: its kinds, its name, and whether it was
/// compiled for tests.
type Unit = (Vec<String>, String, bool);

/// What the compiler read, per member.
pub(super) struct Loads {
    /// Every file outside its reader's own directory.
    pub(super) outside: BTreeSet<Load>,
    /// Members with a unit that did not compile on this host, so some of
    /// their loads are unseen.
    pub(super) unbuilt: BTreeSet<String>,
    /// Units the compiler reported with no dep-info to read: an unread unit
    /// fails closed, listed or not.
    pub(super) unread: Vec<String>,
}

/// The dep-info, compiled units and build-script output directories of one
/// `cargo check`.
#[derive(Default)]
struct Pass {
    dep_infos: Vec<(String, PathBuf)>,
    units: BTreeMap<String, BTreeSet<Unit>>,
    features: BTreeMap<String, BTreeSet<String>>,
    unread: Vec<String>,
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
        let name = (*name).to_owned();
        match message.reason.as_str() {
            "compiler-artifact" => {
                let (Some(target), Some(profile)) = (message.target, message.profile) else {
                    pass.unread
                        .push(format!("{name}: an artifact without its target"));
                    continue;
                };
                let build_script = target.kind.iter().any(|kind| kind == "custom-build");
                let mut read = false;
                for artifact in &message.filenames {
                    for dep_info in dep_info_of(artifact, build_script) {
                        read = true;
                        pass.dep_infos.push((name.clone(), dep_info));
                    }
                }
                if !read {
                    pass.unread.push(format!(
                        "{name}: {} `{}` left no dep-info",
                        target.kind.join(","),
                        target.name
                    ));
                    continue;
                }
                pass.features
                    .entry(name.clone())
                    .or_default()
                    .extend(message.features);
                pass.units.entry(name).or_default().insert((
                    target.kind,
                    target.name,
                    profile.test,
                ));
            }
            "build-script-executed" => {
                if let Some(out_dir) = message.out_dir {
                    pass.out_dirs
                        .entry(name)
                        .or_default()
                        .push(fs::canonicalize(&out_dir).unwrap_or(out_dir));
                }
            }
            _ => {}
        }
    }
    Ok(pass)
}

impl Graph {
    /// The units `cargo check --all-targets` compiles for a member, given
    /// the features its units were compiled with: every target in check
    /// mode, and in test mode where it is tested (a test or bench target
    /// only in test mode, a build script once). A target whose required
    /// features are off is not compiled.
    fn expected_units(&self, name: &str, features: &BTreeSet<String>) -> BTreeSet<Unit> {
        let mut units = BTreeSet::new();
        let Some(package) = self
            .metadata
            .packages
            .iter()
            .find(|package| package.name == name && self.is_member(&package.id))
        else {
            return units;
        };
        for target in &package.targets {
            if !target
                .required_features
                .iter()
                .all(|feature| features.contains(feature))
            {
                continue;
            }
            let has = |kind: &str| target.kind.iter().any(|own| own == kind);
            let unit = |test: bool| (target.kind.clone(), target.name.clone(), test);
            if has("custom-build") {
                units.insert(unit(false));
            } else if has("test") || has("bench") {
                units.insert(unit(true));
            } else {
                units.insert(unit(false));
                if target.test {
                    units.insert(unit(true));
                }
            }
        }
        units
    }
}

impl Pass {
    /// Members every one of whose expected units compiled and left
    /// dep-info. A member with one failing unit (a binary, a test, a
    /// `#[cfg(test)]` arm) has unread loads, so it is not built.
    fn complete(&self, graph: &Graph, members: &BTreeSet<String>) -> BTreeSet<String> {
        let (no_units, no_features) = (BTreeSet::new(), BTreeSet::new());
        members
            .iter()
            .filter(|name| {
                let units = self.units.get(*name).unwrap_or(&no_units);
                let features = self.features.get(*name).unwrap_or(&no_features);
                !units.is_empty() && graph.expected_units(name, features).is_subset(units)
            })
            .cloned()
            .collect()
    }
}

/// Run `cargo check --workspace --all-targets` at `root` (default features,
/// the gate host's target) and read the dep-info of every unit, fresh or
/// rebuilt. `--keep-going`, so a member the host cannot build is reported
/// rather than hiding the rest. Members with a unit that did not compile
/// then get a second pass with the gate host's platform features
/// (`gate_host_features`, the features `just check-linux` and the Linux
/// lanes build with), since their defaults select a backend the host lacks.
/// A member is built only when every unit of one pass compiled.
pub(super) fn loads(root: &Path, graph: &Graph, features: &[String]) -> Result<Loads, String> {
    let directories = graph.member_directories();
    let members: BTreeSet<String> = directories.keys().cloned().collect();
    let mut pass = check_pass(root, graph, &["--workspace".to_owned()])?;
    let mut built = pass.complete(graph, &members);
    let first_missing: BTreeSet<String> = members.difference(&built).cloned().collect();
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
        built.extend(second.complete(graph, &first_missing));
        pass.dep_infos.extend(second.dep_infos);
        pass.unread.extend(second.unread);
        for (name, out_dirs) in second.out_dirs {
            pass.out_dirs.entry(name).or_default().extend(out_dirs);
        }
        pass.stderr.push_str(&second.stderr);
    }
    let Pass {
        dep_infos,
        unread,
        out_dirs,
        stderr,
        ..
    } = pass;
    let unbuilt: BTreeSet<String> = members.difference(&built).cloned().collect();
    let target = fs::canonicalize(&graph.metadata.target_directory)
        .unwrap_or_else(|_| graph.metadata.target_directory.clone());
    let mut outside = BTreeSet::new();
    for (name, dep_info) in &dep_infos {
        let text = fs::read_to_string(dep_info)
            .map_err(|error| format!("{}: {error}", dep_info.display()))?;
        let own = &directories[name];
        for path in dep_info_paths(&text) {
            let path = graph.root.join(path);
            // Symlinks resolve: a file is where it really is.
            let real = fs::canonicalize(&path).unwrap_or(path);
            if real == *dep_info {
                continue;
            }
            // A member's own file is one inside its directory and outside
            // the target directory. (A member nested in another member's
            // directory is outside `crates/<dir>` and already refused.)
            if real.starts_with(own) && !real.starts_with(&target) {
                continue;
            }
            let shown = match out_dirs
                .get(name)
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
    if dep_infos.is_empty() {
        return Err(format!(
            "neutral debt: cargo check compiled no workspace unit; the loads cannot be read:\n{}",
            stderr
        ));
    }
    Ok(Loads {
        outside,
        unbuilt,
        unread,
    })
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

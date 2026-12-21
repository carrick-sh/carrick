//! Base-relative ratchet for personality and backend debt in neutral crates
//! (#3734). The design is in `docs/neutral-debt.md`.
//!
//! The check has two layers with different authority:
//!
//! - Layer 1, the hard boundary (`neutral_debt/graph.rs`): what Cargo resolves
//!   (`personality_edge`, `personality_reach`, `codegen_edge`,
//!   `external_crate`, as sets of edges keyed by dependency, kind and
//!   target) and what rustc read (`external_load`, `gate_host_unbuilt`, as
//!   sets of exact paths and crates checked against every unit's dep-info).
//! - Layer 2, trend counters from the source census (`personality_ref`,
//!   `backend_cfg`, `backend_item`, `external_path`).
//!
//! Membership (`scripts/migrate/neutral-debt-policy.json`) puts every member
//! on one side, keyed by package identity (its directory and its name), and
//! a change of side is admitted, never counted.
//!
//! There is no ceilings file: the base is counted from its own sources with
//! the head's scanner and the head's sides, so retired debt leaves no room to
//! add it back. A rise, or a layer-1 item the base lacks, needs a
//! `neutral_debt_admissions` entry in `scripts/migrate/authority-moves.json`
//! that this change adds, naming the family, the crate, the admitted
//! ceiling, a reason and the retiring issue.

use crate::debt_moves::{DebtMoves, NeutralDebtAdmission};
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

mod graph;
mod names;

use names::{Resolver, Target, Targets};

pub const POLICY_PATH: &str = "scripts/migrate/neutral-debt-policy.json";

/// The neutral API crate is named like a personality and is not one.
const NEUTRAL_API: &str = "carrick-personality-api";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    // Layer 1, from `cargo metadata` and the compiler's dep-info.
    PersonalityEdge,
    PersonalityReach,
    CodegenEdge,
    ExternalCrate,
    ExternalLoad,
    GateHostUnbuilt,
    // Layer 2, trend counters from the source census.
    PersonalityRef,
    BackendCfg,
    BackendItem,
    ExternalPath,
    // Membership: a change of side is admitted, never counted.
    PersonalitySide,
    BinderSide,
    BackendSide,
    NeutralSide,
}

impl Family {
    const ALL: [Self; 14] = [
        Self::PersonalityEdge,
        Self::PersonalityReach,
        Self::CodegenEdge,
        Self::ExternalCrate,
        Self::ExternalLoad,
        Self::GateHostUnbuilt,
        Self::PersonalityRef,
        Self::BackendCfg,
        Self::BackendItem,
        Self::ExternalPath,
        Self::PersonalitySide,
        Self::BinderSide,
        Self::BackendSide,
        Self::NeutralSide,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::PersonalityEdge => "personality_edge",
            Self::PersonalityReach => "personality_reach",
            Self::CodegenEdge => "codegen_edge",
            Self::ExternalCrate => "external_crate",
            Self::ExternalLoad => "external_load",
            Self::GateHostUnbuilt => "gate_host_unbuilt",
            Self::PersonalityRef => "personality_ref",
            Self::BackendCfg => "backend_cfg",
            Self::BackendItem => "backend_item",
            Self::ExternalPath => "external_path",
            Self::PersonalitySide => "personality_side",
            Self::BinderSide => "binder_side",
            Self::BackendSide => "backend_side",
            Self::NeutralSide => "neutral_side",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|family| family.name() == name)
    }

    /// A membership family names the side a crate moves to; it is admitted
    /// per change of side, not ratcheted as a count.
    fn is_membership(self) -> bool {
        matches!(
            self,
            Self::PersonalitySide | Self::BinderSide | Self::BackendSide | Self::NeutralSide
        )
    }
}

pub type Counts = BTreeMap<(Family, String), u64>;

/// One layer-1 debt item, by identity: what an edge reaches, through which
/// direct dependency, with which kind (normal, dev or build) and target; or
/// the exact file a load reads. A layer-1 counter is the number of its
/// items, and an item the base lacks is a rise even when the count holds
/// (one edge or load swapped for another, a dev edge promoted to normal).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Item {
    /// The package an edge reaches, the file a load reads, or the crate
    /// the gate host cannot build.
    subject: String,
    /// The direct dependency a transitive item is reached through.
    via: Option<String>,
    /// `normal`, `dev` or `build` for an edge; `load` or `unbuilt`.
    kind: String,
    /// An edge's platform (`*` for all of them); empty otherwise.
    target: String,
}

impl Item {
    fn edge(subject: &str, via: Option<&str>, kind: Option<&str>, target: Option<&str>) -> Self {
        Self {
            subject: subject.to_owned(),
            via: via.map(str::to_owned),
            kind: kind.unwrap_or("normal").to_owned(),
            target: target.unwrap_or("*").to_owned(),
        }
    }

    fn listed(subject: &str, kind: &str) -> Self {
        Self {
            subject: subject.to_owned(),
            via: None,
            kind: kind.to_owned(),
            target: String::new(),
        }
    }

    /// The same item with base package names carried to the head's.
    fn renamed(&self, rename: &impl Fn(&str) -> String) -> Self {
        if self.kind == "load" {
            return self.clone();
        }
        Self {
            subject: rename(&self.subject),
            via: self.via.as_deref().map(rename),
            ..self.clone()
        }
    }
}

impl std::fmt::Display for Item {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind.as_str() {
            "load" | "unbuilt" => write!(formatter, "{}", self.subject),
            kind => {
                write!(formatter, "{}", self.subject)?;
                if let Some(via) = &self.via {
                    write!(formatter, " via {via}")?;
                }
                write!(formatter, " ({kind}, {})", self.target)
            }
        }
    }
}

pub type Items = BTreeMap<(Family, String), BTreeSet<Item>>;

/// Every counter of a tree, with the items behind each layer-1 one.
#[derive(Debug, Default, Clone)]
pub struct Tally {
    counts: Counts,
    items: Items,
}

impl Tally {
    /// Add items; their counters become their sizes.
    fn add_items(&mut self, items: Items) {
        for (key, set) in items {
            let merged = self.items.entry(key.clone()).or_default();
            merged.extend(set);
            self.counts.insert(key, merged.len() as u64);
        }
    }

    /// The same tally with base crate names carried to the head's, so a
    /// renamed crate keeps its debt and its edges.
    fn renamed(&self, rename: &impl Fn(&str) -> String) -> Self {
        let mut tally = Self::default();
        for ((family, name), count) in &self.counts {
            if !self.items.contains_key(&(*family, name.clone())) {
                *tally.counts.entry((*family, rename(name))).or_default() += count;
            }
        }
        tally.add_items(
            self.items
                .iter()
                .map(|((family, name), set)| {
                    (
                        (*family, rename(name)),
                        set.iter().map(|item| item.renamed(rename)).collect(),
                    )
                })
                .collect(),
        );
        tally
    }
}

/// The side of the boundary a workspace crate is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    /// The personality and its Linux-specific kernel crates.
    Personality,
    /// Crates that bind a personality to the kernel.
    Binder,
    /// ISA and backend crates: exempt from the backend families only.
    Backend,
    /// Everything else.
    Neutral,
}

impl Side {
    fn family(self) -> Family {
        match self {
            Self::Personality => Family::PersonalitySide,
            Self::Binder => Family::BinderSide,
            Self::Backend => Family::BackendSide,
            Self::Neutral => Family::NeutralSide,
        }
    }
}

/// A file a crate's compiled units read from outside the crate's own
/// directory (layer 1, from dep-info).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExternalLoad {
    crate_name: String,
    /// Relative to the repository root, or `$OUT_DIR/<path>` for the
    /// crate's own build-script output.
    file: String,
}

/// A member the gate host cannot compile, so its loads go unread. The
/// entry is itself an admission: it says why, and which issue retires it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
struct Unbuilt {
    crate_name: String,
    reason: String,
    issue: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    schema: u32,
    /// The personality and its client crates: an edge onto one is debt.
    personality_crates: Vec<String>,
    /// Crates whose job is to bind a personality to the kernel (the product
    /// binary, tools that name it). Their own edges are not debt.
    personality_binders: Vec<String>,
    /// ISA and backend crates: per-arch mechanics are their purpose.
    backend_crates: Vec<String>,
    /// Every other workspace crate. Each member is on exactly one list.
    neutral_crates: Vec<String>,
    /// Every file a crate's units read from outside its own directory.
    external_loads: Vec<ExternalLoad>,
    /// Members the gate host cannot compile, so their loads go unread.
    gate_host_unbuilt: Vec<Unbuilt>,
    /// Features for a second pass over members whose default features do
    /// not build on the gate host (`--no-default-features --features ...`).
    gate_host_features: Vec<String>,
}

impl Policy {
    fn parse(text: &str) -> Result<Self, String> {
        let policy: Self =
            serde_json::from_str(text).map_err(|error| format!("{POLICY_PATH}: {error}"))?;
        if policy.schema != 3 {
            return Err("unknown neutral debt policy schema".to_owned());
        }
        let mut seen = BTreeSet::new();
        for name in policy.lists().flat_map(|(_, list)| list) {
            if name.is_empty() || !seen.insert(name) {
                return Err(format!(
                    "neutral debt policy lists `{name}` twice or an empty name; each crate is on one side"
                ));
            }
        }
        let loads: BTreeSet<_> = policy.external_loads.iter().collect();
        let unbuilt: BTreeSet<_> = policy
            .gate_host_unbuilt
            .iter()
            .map(|unbuilt| &unbuilt.crate_name)
            .collect();
        if loads.len() != policy.external_loads.len()
            || unbuilt.len() != policy.gate_host_unbuilt.len()
        {
            return Err("neutral debt policy lists a load or an unbuilt crate twice".to_owned());
        }
        if let Some(unbuilt) = policy
            .gate_host_unbuilt
            .iter()
            .find(|unbuilt| unbuilt.issue == 0 || unbuilt.reason.trim().len() < 16)
        {
            return Err(format!(
                "neutral debt policy: the `gate_host_unbuilt` entry for {} needs a reason and a retiring issue",
                unbuilt.crate_name
            ));
        }
        if policy
            .personality_crates
            .iter()
            .any(|name| name == NEUTRAL_API)
        {
            return Err("the neutral API crate cannot be a personality".to_owned());
        }
        Ok(policy)
    }

    fn lists(&self) -> impl Iterator<Item = (Side, &Vec<String>)> {
        [
            (Side::Personality, &self.personality_crates),
            (Side::Binder, &self.personality_binders),
            (Side::Backend, &self.backend_crates),
            (Side::Neutral, &self.neutral_crates),
        ]
        .into_iter()
    }

    fn side(&self, package: &str) -> Option<Side> {
        self.lists()
            .find(|(_, list)| list.iter().any(|name| name == package))
            .map(|(side, _)| side)
    }

    fn is_personality(&self, package: &str) -> bool {
        // An out-of-tree personality is caught by name; in-tree ones are listed.
        self.personality_crates.iter().any(|name| name == package)
            || named_like_personality(package)
    }

    /// A crate whose name, written in a neutral crate's source, is a
    /// personality reference: a personality, or a binder that re-exports one.
    fn named_as_personality(&self, package: &str) -> bool {
        self.personality_exempt(package)
    }

    fn personality_exempt(&self, package: &str) -> bool {
        self.is_personality(package) || self.personality_binders.iter().any(|name| name == package)
    }

    fn backend_exempt(&self, package: &str) -> bool {
        self.backend_crates.iter().any(|name| name == package)
    }

    /// Every workspace member is on exactly one list, every listed crate is
    /// a member, and a member named like a personality is listed as one.
    fn classify(&self, members: &BTreeSet<String>) -> Result<(), String> {
        let mut problems = Vec::new();
        for member in members {
            match self.side(member) {
                None => problems.push(format!(
                    "  {member} is on no list: add it to `neutral_crates` (or admit another side)"
                )),
                Some(side) if named_like_personality(member) && side != Side::Personality => {
                    problems.push(format!(
                        "  {member} is named like a personality and must be in `personality_crates`"
                    ));
                }
                Some(_) => {}
            }
        }
        for (_, list) in self.lists() {
            for name in list.iter().filter(|name| !members.contains(*name)) {
                problems.push(format!("  {name} is listed but is not a workspace member"));
            }
        }
        for name in self
            .gate_host_unbuilt
            .iter()
            .map(|unbuilt| &unbuilt.crate_name)
            .filter(|name| !members.contains(*name))
        {
            problems.push(format!(
                "  {name} is listed as unbuilt but is not a workspace member"
            ));
        }
        if problems.is_empty() {
            return Ok(());
        }
        Err(format!(
            "neutral debt: {POLICY_PATH} does not classify the workspace:\n{}",
            problems.join("\n")
        ))
    }

    /// The policy's own lists as items, by exact path: adding a load or an
    /// unbuilt crate, or swapping one listed file for another, is a rise.
    fn listed_items(&self) -> Items {
        let mut items = Items::new();
        for load in &self.external_loads {
            items
                .entry((Family::ExternalLoad, load.crate_name.clone()))
                .or_default()
                .insert(Item::listed(&load.file, "load"));
        }
        for unbuilt in &self.gate_host_unbuilt {
            items
                .entry((Family::GateHostUnbuilt, unbuilt.crate_name.clone()))
                .or_default()
                .insert(Item::listed(&unbuilt.crate_name, "unbuilt"));
        }
        items
    }

    fn is_unbuilt(&self, name: &str) -> bool {
        self.gate_host_unbuilt
            .iter()
            .any(|unbuilt| unbuilt.crate_name == name)
    }

    /// The head's sides, written in the base's package names, so the base
    /// is counted with the head's policy whatever its crates were called.
    /// A base crate the head no longer has keeps the base's side.
    fn view(&self, identity: &Identity, base: Option<&Self>) -> Self {
        let mut view = Self {
            personality_crates: Vec::new(),
            personality_binders: Vec::new(),
            backend_crates: Vec::new(),
            neutral_crates: Vec::new(),
            ..self.clone()
        };
        for name in identity.base.keys() {
            let side = match identity.counterpart(name) {
                Some(head) => self.side(head),
                None => base.and_then(|base| base.side(name)),
            };
            let list = match side {
                Some(Side::Personality) => &mut view.personality_crates,
                Some(Side::Binder) => &mut view.personality_binders,
                Some(Side::Backend) => &mut view.backend_crates,
                Some(Side::Neutral) => &mut view.neutral_crates,
                None => continue,
            };
            list.push(name.clone());
        }
        view
    }
}

/// Package identity across a change: each member's directory, which a
/// rename of the package cannot move, and its name, which a move of the
/// directory keeps.
struct Identity {
    /// Base member name to its directory.
    base: BTreeMap<String, String>,
    /// Head member name to its directory.
    head: BTreeMap<String, String>,
}

impl Identity {
    /// The head members a base member is: the one in its directory and the
    /// one with its name (one crate, unless the change swapped them).
    fn counterparts(&self, base_name: &str) -> BTreeSet<&str> {
        let mut found = BTreeSet::new();
        if let Some(directory) = self.base.get(base_name) {
            found.extend(
                self.head
                    .iter()
                    .filter(|(_, head)| *head == directory)
                    .map(|(name, _)| name.as_str()),
            );
        }
        if let Some((name, _)) = self.head.get_key_value(base_name) {
            found.insert(name.as_str());
        }
        found
    }

    /// The head member a base member's counters carry to: the one in its
    /// directory first, else the one with its name.
    fn counterpart(&self, base_name: &str) -> Option<&str> {
        let directory = self.base.get(base_name);
        self.head
            .iter()
            .find(|(_, head)| Some(*head) == directory)
            .map(|(name, _)| name.as_str())
            .or_else(|| {
                self.head
                    .get_key_value(base_name)
                    .map(|(name, _)| name.as_str())
            })
    }

    fn rename(&self, base_name: &str) -> String {
        self.counterpart(base_name).unwrap_or(base_name).to_owned()
    }
}

/// An out-of-tree personality is recognised by name (`*personality*` in any
/// letter case), except the neutral API crate.
fn named_like_personality(package: &str) -> bool {
    package.to_ascii_lowercase().contains("personality") && package != NEUTRAL_API
}

fn rust_name(package: &str) -> String {
    package.replace('-', "_")
}

/// An identifier as Rust resolves it: `r#name` is `name`.
fn unraw(ident: &proc_macro2::Ident) -> String {
    let name = ident.to_string();
    match name.strip_prefix("r#") {
        Some(bare) => bare.to_owned(),
        None => name,
    }
}

/// `path` with `.` and `..` resolved lexically.
fn normalized(path: &Path) -> PathBuf {
    crate::authority_source::normalized_path(path)
}

/// The census reads only `crates/`, and follows no symlink: a file Cargo or
/// rustc would load from anywhere else is debt it cannot see, so it fails
/// closed instead.
fn contained(root: &Path, path: &Path, what: &str) -> Result<PathBuf, String> {
    let crates = root.join("crates");
    let path = normalized(path);
    let relative = path.strip_prefix(&crates).map_err(|_| {
        format!(
            "neutral debt: {what} {} is outside crates/; the census cannot count it",
            path.display()
        )
    })?;
    let mut walked = crates.clone();
    for component in relative.components() {
        walked.push(component);
        if fs::symlink_metadata(&walked).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            return Err(format!(
                "neutral debt: {what} {} goes through a symlink; the census follows none",
                path.display()
            ));
        }
    }
    Ok(path)
}

struct Manifest {
    package: String,
    directory: PathBuf,
    /// The library's root file.
    library: PathBuf,
    /// The library's Rust name when `[lib] name` renames it.
    lib_name: Option<String>,
    /// (dependency key as written, real package name, kind).
    edges: BTreeSet<(String, String, &'static str)>,
    /// Cargo target roots: (file, production).
    roots: Vec<(PathBuf, bool)>,
}

/// Cargo accepts both spellings of the dev and build tables.
const DEPENDENCY_KINDS: [(&str, &str); 5] = [
    ("dependencies", "normal"),
    ("dev-dependencies", "dev"),
    ("dev_dependencies", "dev"),
    ("build-dependencies", "build"),
    ("build_dependencies", "build"),
];

fn dependency_tables<'a>(manifest: &'a toml::Table) -> Vec<(&'static str, &'a toml::Table)> {
    let mut tables = Vec::new();
    let mut collect = |table: &'a toml::Table| {
        for (key, kind) in DEPENDENCY_KINDS {
            if let Some(dependencies) = table.get(key).and_then(toml::Value::as_table) {
                tables.push((kind, dependencies));
            }
        }
    };
    collect(manifest);
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values().filter_map(toml::Value::as_table) {
            collect(target);
        }
    }
    tables
}

/// Every Cargo target root, default or declared. `crate_sources` checks a
/// declared path where it checks every file: inside `crates/`, no symlink.
fn target_roots(directory: &Path, manifest: &toml::Table) -> Result<Vec<(PathBuf, bool)>, String> {
    let mut roots = Vec::new();
    if let Some(path) = manifest
        .get("lib")
        .and_then(|lib| lib.get("path"))
        .and_then(toml::Value::as_str)
    {
        roots.push((directory.join(path), true));
    }
    for (table, production) in [
        ("bin", true),
        ("test", false),
        ("example", false),
        ("bench", false),
    ] {
        for target in manifest
            .get(table)
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(path) = target.get("path").and_then(toml::Value::as_str) {
                roots.push((directory.join(path), production));
            }
        }
    }
    match manifest
        .get("package")
        .and_then(|package| package.get("build"))
    {
        Some(toml::Value::String(path)) => roots.push((directory.join(path), true)),
        Some(toml::Value::Boolean(false)) => {}
        _ => roots.push((directory.join("build.rs"), true)),
    }
    roots.push((directory.join("src/lib.rs"), true));
    roots.push((directory.join("src/main.rs"), true));
    for (folder, production) in [
        ("src/bin", true),
        ("tests", false),
        ("examples", false),
        ("benches", false),
    ] {
        let Ok(entries) = fs::read_dir(directory.join(folder)) else {
            continue;
        };
        for entry in entries {
            let path = entry.map_err(|error| error.to_string())?.path();
            roots.push((path.join("main.rs"), production));
            if path.extension().is_some_and(|extension| extension == "rs") {
                roots.push((path, production));
            }
        }
    }
    // A declared root that is missing is Cargo's error, not debt.
    roots.retain(|(path, _)| path.is_file() || fs::symlink_metadata(path).is_ok());
    Ok(roots)
}

fn read_manifest(path: &Path, workspace: Option<&toml::Table>) -> Result<Option<Manifest>, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let manifest: toml::Table =
        toml::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    let Some(package) = manifest
        .get("package")
        .and_then(|package| package.get("name"))
        .and_then(toml::Value::as_str)
    else {
        return Ok(None);
    };
    let directory = path.parent().unwrap_or(Path::new(".")).to_path_buf();
    let mut edges = BTreeSet::new();
    for (kind, table) in dependency_tables(&manifest) {
        for (key, value) in table {
            let own = value.get("package").and_then(toml::Value::as_str);
            let inherited = value
                .get("workspace")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false);
            let real = match (own, inherited) {
                (Some(package), _) => package,
                (None, true) => workspace
                    .and_then(|workspace| workspace.get(key))
                    .and_then(|entry| entry.get("package"))
                    .and_then(toml::Value::as_str)
                    .unwrap_or(key),
                (None, false) => key,
            };
            edges.insert((key.clone(), real.to_owned(), kind));
        }
    }
    let lib_name = manifest
        .get("lib")
        .and_then(|lib| lib.get("name"))
        .and_then(toml::Value::as_str)
        .map(rust_name);
    let library = manifest
        .get("lib")
        .and_then(|lib| lib.get("path"))
        .and_then(toml::Value::as_str)
        .unwrap_or("src/lib.rs");
    Ok(Some(Manifest {
        package: package.to_owned(),
        library: directory.join(library),
        roots: target_roots(&directory, &manifest)?,
        directory,
        lib_name,
        edges,
    }))
}

fn manifests(root: &Path) -> Result<Vec<Manifest>, String> {
    let workspace_text = fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|error| format!("workspace manifest: {error}"))?;
    let workspace: toml::Table =
        toml::from_str(&workspace_text).map_err(|error| format!("workspace manifest: {error}"))?;
    // Only `crates/*` is scanned, so a member anywhere else would be debt the
    // census cannot see.
    let members = workspace
        .get("workspace")
        .and_then(|workspace| workspace.get("members"))
        .and_then(toml::Value::as_array);
    if !members.is_some_and(|members| members.len() == 1 && members[0].as_str() == Some("crates/*"))
    {
        return Err(
            "neutral debt: workspace members must be exactly [\"crates/*\"]; a member \
             elsewhere would not be counted"
                .to_owned(),
        );
    }
    if workspace.contains_key("package") {
        return Err(
            "neutral debt: the workspace root is a package; its sources would not be counted"
                .to_owned(),
        );
    }
    let dependencies = workspace
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table);
    let crates = root.join("crates");
    let mut manifests = Vec::new();
    for entry in fs::read_dir(&crates).map_err(|error| format!("{}: {error}", crates.display()))? {
        let path = entry
            .map_err(|error| error.to_string())?
            .path()
            .join("Cargo.toml");
        if path.exists()
            && let Some(manifest) = read_manifest(&path, dependencies)?
        {
            manifests.push(manifest);
        }
    }
    if manifests.is_empty() {
        return Err("neutral debt: no workspace crates found; the census is vacuous".to_owned());
    }
    manifests.sort_by(|left, right| left.package.cmp(&right.package));
    Ok(manifests)
}

/// Lowercase words of a snake- or camel-case identifier or feature name.
/// An acronym run ends where a capitalised word starts: `KVMSlot` is
/// `kvm`, `slot`. Digits stay with the word they follow: `X86Frame`.
fn words(name: &str) -> Vec<String> {
    let name = name.strip_prefix("r#").unwrap_or(name);
    let mut words = Vec::new();
    for part in name.split(['_', '-']) {
        let characters: Vec<char> = part.chars().collect();
        let mut word = String::new();
        for (index, character) in characters.iter().enumerate() {
            let previous = index.checked_sub(1).map(|index| characters[index]);
            let after_lower = previous
                .is_some_and(|previous| previous.is_lowercase() || previous.is_ascii_digit());
            let ends_acronym = previous.is_some_and(char::is_uppercase)
                && characters
                    .get(index + 1)
                    .is_some_and(|next| next.is_lowercase());
            if character.is_uppercase() && (after_lower || ends_acronym) && !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            word.extend(character.to_lowercase());
        }
        if !word.is_empty() {
            words.push(word);
        }
    }
    words
}

const BACKEND_WORDS: [&str; 11] = [
    "x86", "aarch64", "arm64", "a64", "amd64", "hvf", "kvm", "bhyve", "nvmm", "softcpu", "cpl0",
];

fn names_backend(name: &str) -> bool {
    words(name)
        .iter()
        .any(|word| BACKEND_WORDS.contains(&word.as_str()))
}

fn feature_names_backend(feature: &str) -> bool {
    // `soft` alone is a backend only as a feature (`soft-a64`); as an
    // identifier word it is also a resource limit.
    words(feature)
        .iter()
        .any(|word| BACKEND_WORDS.contains(&word.as_str()) || word.starts_with("soft"))
}

fn is_punct(token: Option<&TokenTree>, character: char) -> bool {
    matches!(token, Some(TokenTree::Punct(punct)) if punct.as_char() == character)
}

/// The value of a string literal, raw or not.
fn string_value(token: Option<&TokenTree>) -> Option<String> {
    let Some(TokenTree::Literal(literal)) = token else {
        return None;
    };
    syn::parse_str::<syn::LitStr>(&literal.to_string())
        .ok()
        .map(|literal| literal.value())
}

/// `feature = "<backend>"` at `index`.
fn backend_feature_at(tokens: &[TokenTree], index: usize) -> bool {
    matches!(&tokens[index], TokenTree::Ident(ident) if unraw(ident) == "feature")
        && is_punct(tokens.get(index + 1), '=')
        && string_value(tokens.get(index + 2)).is_some_and(|value| feature_names_backend(&value))
}

/// Backend selectors inside a `cfg`/`cfg_attr`/`cfg!` argument list, every
/// applied attribute of a `cfg_attr` included: each `target_arch`, each
/// backend-named feature or custom cfg, and each macro metavariable (a
/// predicate the scanner cannot see is counted, not trusted).
fn predicate_fragments(tokens: &[TokenTree]) -> u64 {
    let mut fragments = 0;
    for (index, token) in tokens.iter().enumerate() {
        fragments += match token {
            TokenTree::Ident(ident) => {
                let name = unraw(ident);
                u64::from(
                    name == "target_arch"
                        || backend_feature_at(tokens, index)
                        || (name != "feature" && names_backend(&name)),
                )
            }
            TokenTree::Punct(punct) => u64::from(punct.as_char() == '$'),
            TokenTree::Group(group) => {
                predicate_fragments(&group.stream().into_iter().collect::<Vec<_>>())
            }
            TokenTree::Literal(_) => 0,
        };
    }
    fragments
}

/// Only a proven-false predicate exempts code, as in `terminal_custody`.
fn attribute_is_test_only(body: &[TokenTree]) -> bool {
    match body {
        [TokenTree::Ident(ident)] => ident == "test",
        [TokenTree::Ident(ident), TokenTree::Group(group)] if ident == "cfg" => {
            syn::parse2::<syn::Meta>(group.stream())
                .is_ok_and(|meta| crate::terminal_custody::absent_in_production(&meta))
        }
        _ => false,
    }
}

/// Every `path = "..."` in an attribute, a `cfg_attr`'s applied ones too.
fn path_literals(tokens: &[TokenTree], out: &mut Vec<String>) {
    for (index, token) in tokens.iter().enumerate() {
        match token {
            TokenTree::Ident(ident)
                if unraw(ident) == "path" && is_punct(tokens.get(index + 1), '=') =>
            {
                out.extend(string_value(tokens.get(index + 2)));
            }
            TokenTree::Group(group) => {
                path_literals(&group.stream().into_iter().collect::<Vec<_>>(), out);
            }
            _ => {}
        }
    }
}

/// What a `use` leaf binds.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Binds {
    Name(String),
    /// `as _`.
    Nothing,
    Glob,
}

/// One binding a `use` or `extern crate` item makes.
#[derive(Debug, Clone)]
struct UseLeaf {
    /// Every segment of the imported path, the leaf included.
    path: Vec<String>,
    binds: Binds,
    /// `pub` (not `pub(crate)` and narrower): visible to dependents.
    public: bool,
}

fn parse_use(tokens: &[TokenTree], prefix: &[String], public: bool, out: &mut Vec<UseLeaf>) {
    if tokens.is_empty() {
        return;
    }
    let mut path = prefix.to_vec();
    let mut index = 0;
    while let Some(token) = tokens.get(index) {
        match token {
            TokenTree::Ident(ident) if ident == "as" => {
                let binding = match tokens.get(index + 1) {
                    Some(TokenTree::Ident(alias)) => unraw(alias),
                    _ => return,
                };
                if path.last().is_some_and(|last| last == "self") {
                    path.pop();
                }
                let binds = if binding == "_" {
                    Binds::Nothing
                } else {
                    Binds::Name(binding)
                };
                out.push(UseLeaf {
                    path,
                    binds,
                    public,
                });
                return;
            }
            TokenTree::Ident(ident) => path.push(unraw(ident)),
            TokenTree::Punct(punct) if punct.as_char() == '*' => {
                out.push(UseLeaf {
                    path,
                    binds: Binds::Glob,
                    public,
                });
                return;
            }
            TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                for part in inner.split(|token| is_punct(Some(token), ',')) {
                    parse_use(part, &path, public, out);
                }
                return;
            }
            _ => {}
        }
        index += 1;
    }
    if path.last().is_some_and(|last| last == "self") {
        path.pop();
    }
    if let Some(binding) = path.last().cloned() {
        out.push(UseLeaf {
            path,
            binds: Binds::Name(binding),
            public,
        });
    }
}

/// `pub` without a narrowing `(crate)`, `(super)`, `(self)` or `(in ...)`.
fn is_public(tokens: &[TokenTree], index: usize) -> bool {
    match index.checked_sub(1).map(|at| &tokens[at]) {
        Some(TokenTree::Ident(ident)) => ident == "pub",
        Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis => false,
        _ => false,
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct SourceCounts {
    personality_refs: u64,
    backend_cfgs: u64,
    backend_items: u64,
}

/// What one file loads and binds, read once before anything is counted.
#[derive(Debug, Default)]
struct FileShape {
    /// Files a `mod name;` or `include!` may load: (candidates, live). Live is
    /// relative to the file: false inside test-only code.
    loads: Vec<(Vec<PathBuf>, bool)>,
    /// `include!`s of a computed path.
    opaque_includes: u64,
    uses: Vec<UseLeaf>,
}

/// Names, and what each is bound to.
type Bindings = BTreeMap<String, Targets>;

/// How a crate's sources name the personality.
struct Names<'a> {
    policy: &'a Policy,
    resolver: &'a Resolver<'a>,
    /// Personality and binder crate names, as this crate may write them.
    roots: Bindings,
    /// Names bound in the file being counted from a personality path,
    /// wherever they are written in it.
    file: Bindings,
    /// Names bound anywhere in this crate: they count where they are
    /// reached by path (`crate::p`, `super::p`).
    crate_wide: Bindings,
    /// A dependency's key, its package, and the personality names it exports.
    exports: BTreeMap<String, (&'a str, &'a BTreeSet<String>)>,
}

impl Names<'_> {
    /// A reference that leads here is debt: its definition is on the
    /// personality's side, or was not found.
    fn is_debt(&self, target: &Target) -> bool {
        match target {
            Target::Module(package, _) | Target::Item(package) => {
                self.policy.named_as_personality(package)
            }
            Target::Unknown => true,
        }
    }

    fn follow(&self, starts: &Targets, path: &[String]) -> Targets {
        starts
            .iter()
            .flat_map(|start| self.resolver.follow(start, path))
            .collect()
    }

    /// Where a `use` path leads if it goes through the personality: it
    /// starts at a personality name or one this crate binds from it, reaches
    /// a bound name through `crate::`/`super::`/`self::`, or goes through a
    /// dependency's personality re-export. A neutral item is left out, so
    /// its name is never bound as the personality's; a neutral module is
    /// kept, because it may itself re-export the personality.
    fn through_personality(&self, path: &[String]) -> Targets {
        let mut found = Targets::new();
        let Some((first, rest)) = path.split_first() else {
            return found;
        };
        let searched = if LOCAL_ROOTS.contains(&first.as_str()) {
            path.len()
        } else {
            1
        };
        for (index, segment) in path.iter().enumerate().take(searched) {
            for bound in [&self.roots, &self.crate_wide] {
                if let Some(starts) = bound.get(segment) {
                    found.extend(self.follow(starts, &path[index + 1..]));
                }
            }
        }
        if let Some((package, exported)) = self.exports.get(first)
            && rest.iter().any(|segment| exported.contains(segment))
        {
            found.extend(self.follow(&crate_root(package), rest));
        }
        found.retain(|target| self.is_debt(target) || matches!(target, Target::Module(..)));
        found
    }

    /// Bind crate-wide, to a fixed point across all the crate's files (a
    /// `use` is order-independent and crate-visible), every name a `use ...
    /// as`, braced `self as`, plain module or item import, or `extern crate
    /// ... as` takes from a personality path. Returns the exported names.
    fn bind(&mut self, sources: &CrateSources) -> BTreeSet<String> {
        let mut exported = BTreeSet::new();
        loop {
            let mut grew = false;
            for leaf in sources.files.values().flat_map(|(_, shape)| &shape.uses) {
                let Binds::Name(name) = &leaf.binds else {
                    continue;
                };
                let targets = self.through_personality(&leaf.path);
                if targets.is_empty() {
                    continue;
                }
                if leaf.public {
                    exported.insert(name.clone());
                }
                let bound = self.crate_wide.entry(name.clone()).or_default();
                let before = bound.len();
                bound.extend(targets);
                grew |= bound.len() != before;
            }
            if !grew {
                return exported;
            }
        }
    }

    /// Bind the names `shape`'s file sees: those it binds, and every
    /// crate-wide one a local glob (`use super::*`) brings in.
    fn enter_file(&mut self, shape: &FileShape) {
        let mut file = Bindings::new();
        for leaf in &shape.uses {
            match &leaf.binds {
                Binds::Name(name) => {
                    let targets = self.through_personality(&leaf.path);
                    if !targets.is_empty() {
                        file.entry(name.clone()).or_default().extend(targets);
                    }
                }
                Binds::Glob
                    if leaf
                        .path
                        .first()
                        .is_some_and(|first| LOCAL_ROOTS.contains(&first.as_str())) =>
                {
                    for (name, targets) in &self.crate_wide {
                        file.entry(name.clone())
                            .or_default()
                            .extend(targets.iter().cloned());
                    }
                }
                Binds::Glob | Binds::Nothing => {}
            }
        }
        self.file = file;
    }
}

fn crate_root(package: &str) -> Targets {
    Targets::from([Target::Module(package.to_owned(), Vec::new())])
}

struct SourceScan<'a> {
    /// `None` reads a file's shape only; nothing is a reference yet.
    names: Option<&'a Names<'a>>,
    file: &'a Path,
    inline: Vec<String>,
    shape: FileShape,
    counts: SourceCounts,
}

const ITEM_KEYWORDS: [&str; 9] = [
    "mod", "fn", "struct", "enum", "trait", "type", "const", "static", "union",
];

/// Where a `mod name;` in `file`, inside its inline modules `inline`, may
/// load from, read conservatively: both the mod-rs and the non-mod-rs lookup
/// directory, each `path` attribute (a `cfg_attr`'s too) under each, and
/// beside the file.
fn module_candidates(file: &Path, inline: &[String], name: &str, paths: &[String]) -> Vec<PathBuf> {
    let directory = file.parent().unwrap_or(Path::new("."));
    let mut candidates = Vec::new();
    for base in [directory.to_path_buf(), file.with_extension("")] {
        let base = inline.iter().fold(base, |base, part| base.join(part));
        candidates.push(base.join(format!("{name}.rs")));
        candidates.push(base.join(name).join("mod.rs"));
        candidates.extend(paths.iter().map(|path| base.join(path)));
    }
    candidates.extend(paths.iter().map(|path| directory.join(path)));
    candidates
}

impl<'a> SourceScan<'a> {
    fn new(names: Option<&'a Names<'a>>, file: &'a Path) -> Self {
        Self {
            names,
            file,
            inline: Vec::new(),
            shape: FileShape::default(),
            counts: SourceCounts::default(),
        }
    }

    /// `production` is false inside test-only code: references still count,
    /// backend arms do not (a test may drive one ISA on purpose).
    fn walk(&mut self, stream: TokenStream, mut production: bool) {
        let tokens: Vec<TokenTree> = stream.into_iter().collect();
        let mut index = 0;
        // Tokens of the item a test-only attribute applies to.
        let mut test_item = false;
        // `path` attributes of the item that follows.
        let mut paths: Vec<String> = Vec::new();
        while index < tokens.len() {
            let live = production && !test_item;
            match &tokens[index] {
                TokenTree::Punct(punct) if punct.as_char() == '#' => {
                    let inner = is_punct(tokens.get(index + 1), '!');
                    let at = index + 1 + usize::from(inner);
                    if let Some(TokenTree::Group(group)) = tokens.get(at)
                        && group.delimiter() == Delimiter::Bracket
                    {
                        let body: Vec<TokenTree> = group.stream().into_iter().collect();
                        if attribute_is_test_only(&body) {
                            if inner {
                                production = false;
                            } else {
                                test_item = true;
                            }
                        }
                        path_literals(&body, &mut paths);
                        self.walk(group.stream(), production && !test_item);
                        index = at + 1;
                        continue;
                    }
                }
                TokenTree::Punct(punct) if punct.as_char() == ';' => {
                    test_item = false;
                    paths.clear();
                }
                TokenTree::Group(group) => {
                    self.walk(group.stream(), live);
                    if group.delimiter() == Delimiter::Brace {
                        test_item = false;
                        paths.clear();
                    }
                }
                TokenTree::Ident(ident) => {
                    let name = unraw(ident);
                    if name == "cfg" || name == "cfg_attr" {
                        let at = index + 1 + usize::from(is_punct(tokens.get(index + 1), '!'));
                        if let Some(TokenTree::Group(group)) = tokens.get(at)
                            && group.delimiter() == Delimiter::Parenthesis
                        {
                            if live {
                                self.counts.backend_cfgs += predicate_fragments(
                                    &group.stream().into_iter().collect::<Vec<_>>(),
                                );
                            }
                            // References still count; selectors are counted.
                            self.walk(group.stream(), false);
                            index = at + 1;
                            continue;
                        }
                    }
                    // A selector outside any `cfg`: a macro argument that a
                    // `#[cfg($p)]` will apply.
                    if live && (name == "target_arch" || backend_feature_at(&tokens, index)) {
                        self.counts.backend_cfgs += 1;
                    }
                    if name == "use" {
                        let end = tokens[index..]
                            .iter()
                            .position(|token| is_punct(Some(token), ';'))
                            .map_or(tokens.len(), |end| index + end);
                        let public = is_public(&tokens, index);
                        let mut tree = &tokens[index + 1..end];
                        while is_punct(tree.first(), ':') {
                            tree = &tree[1..];
                        }
                        parse_use(tree, &[], public, &mut self.shape.uses);
                    }
                    if name == "extern"
                        && matches!(tokens.get(index + 1), Some(TokenTree::Ident(word)) if word == "crate")
                        && let Some(TokenTree::Ident(krate)) = tokens.get(index + 2)
                    {
                        let binding = match (tokens.get(index + 3), tokens.get(index + 4)) {
                            (Some(TokenTree::Ident(word)), Some(TokenTree::Ident(alias)))
                                if word == "as" =>
                            {
                                unraw(alias)
                            }
                            _ => unraw(krate),
                        };
                        self.shape.uses.push(UseLeaf {
                            path: vec![unraw(krate)],
                            binds: Binds::Name(binding),
                            public: is_public(&tokens, index),
                        });
                    }
                    if name == "mod"
                        && let Some(TokenTree::Ident(module)) = tokens.get(index + 1)
                    {
                        let module = unraw(module);
                        if live && names_backend(&module) {
                            self.counts.backend_items += 1;
                        }
                        match tokens.get(index + 2) {
                            Some(TokenTree::Punct(punct)) if punct.as_char() == ';' => {
                                let candidates =
                                    module_candidates(self.file, &self.inline, &module, &paths);
                                self.shape.loads.push((candidates, live));
                            }
                            Some(TokenTree::Group(group))
                                if group.delimiter() == Delimiter::Brace =>
                            {
                                self.inline.push(module);
                                self.walk(group.stream(), live);
                                self.inline.pop();
                                test_item = false;
                                paths.clear();
                                index += 3;
                                continue;
                            }
                            _ => {}
                        }
                        index += 2;
                        continue;
                    }
                    if name == "include"
                        && is_punct(tokens.get(index + 1), '!')
                        && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                    {
                        let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                        match (arguments.len(), string_value(arguments.first())) {
                            (1, Some(path)) => {
                                let directory = self.file.parent().unwrap_or(Path::new("."));
                                self.shape.loads.push((vec![directory.join(path)], live));
                            }
                            _ => self.shape.opaque_includes += 1,
                        }
                    }
                    if live && ITEM_KEYWORDS.contains(&name.as_str()) {
                        let mut next = index + 1;
                        if matches!(tokens.get(next), Some(TokenTree::Ident(word)) if word == "mut")
                        {
                            next += 1;
                        }
                        if let Some(TokenTree::Ident(item)) = tokens.get(next)
                            && names_backend(&unraw(item))
                        {
                            self.counts.backend_items += 1;
                        }
                    }
                    if let Some(next) = self.names_personality(&tokens, index, &name) {
                        index = next;
                        continue;
                    }
                }
                _ => {}
            }
            index += 1;
        }
    }

    /// Count the path the name at `index` starts, if it goes through the
    /// personality. Returns the index to resume at.
    fn names_personality(
        &mut self,
        tokens: &[TokenTree],
        index: usize,
        name: &str,
    ) -> Option<usize> {
        let names = self.names?;
        if let Some(root) = names.roots.get(name) {
            return Some(self.reference(names, tokens, index + 1, root, Vec::new()).0);
        }
        let mut starts = names.file.get(name).cloned().unwrap_or_default();
        if crate_local_path(tokens, index)
            && let Some(targets) = names.crate_wide.get(name)
        {
            starts.extend(targets.iter().cloned());
        }
        if !starts.is_empty() {
            let (next, counted) = self.reference(names, tokens, index + 1, &starts, Vec::new());
            // Binding is by name, not by module, so what leads to neutral
            // code may be another item's path: read the rest of it too.
            return Some(if counted { next } else { index + 1 });
        }
        // A dependency's re-export of the personality, reached by path:
        // `dep::reexported::Item`.
        let (package, exported) = names.exports.get(name)?;
        let mut path = Vec::new();
        let mut at = index + 1;
        while is_punct(tokens.get(at), ':')
            && is_punct(tokens.get(at + 1), ':')
            && let Some(TokenTree::Ident(segment)) = tokens.get(at + 2)
        {
            path.push(unraw(segment));
            at += 3;
            if path.last().is_some_and(|last| exported.contains(last)) {
                return Some(
                    self.reference(names, tokens, at, &crate_root(package), path)
                        .0,
                );
            }
        }
        None
    }

    /// Count one mention of the personality: a path that starts at `starts`,
    /// `path` of it already read, `index` just past that. Each path or `use`
    /// leaf counts unless it leads to a definition outside the personality.
    /// Returns the index to resume at, and whether anything counted.
    fn reference(
        &mut self,
        names: &Names<'_>,
        tokens: &[TokenTree],
        mut index: usize,
        starts: &Targets,
        mut path: Vec<String>,
    ) -> (usize, bool) {
        let mut leaves = Vec::new();
        let next = loop {
            if !(is_punct(tokens.get(index), ':') && is_punct(tokens.get(index + 1), ':')) {
                // The name an `as` binds is the binding, not another mention.
                break if matches!(tokens.get(index), Some(TokenTree::Ident(word)) if word == "as")
                    && matches!(tokens.get(index + 1), Some(TokenTree::Ident(_)))
                {
                    index + 2
                } else {
                    index
                };
            }
            match tokens.get(index + 2) {
                Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace => {
                    parse_use(&tokens[index + 2..index + 3], &path, false, &mut leaves);
                    break index + 3;
                }
                Some(TokenTree::Ident(segment)) => {
                    path.push(unraw(segment));
                    index += 3;
                }
                _ => break index + 2,
            }
        };
        let mut paths: Vec<Vec<String>> = leaves.into_iter().map(|leaf| leaf.path).collect();
        if paths.is_empty() {
            paths.push(path);
        }
        let counted = paths
            .iter()
            .filter(|path| {
                names
                    .follow(starts, path)
                    .iter()
                    .any(|target| names.is_debt(target))
            })
            .count() as u64;
        self.counts.personality_refs += counted;
        (next, counted != 0)
    }
}

const LOCAL_ROOTS: [&str; 3] = ["crate", "super", "self"];

/// The name at `index` ends a path that starts in this crate:
/// `crate::p`, `super::super::p`, `self::p`.
fn crate_local_path(tokens: &[TokenTree], index: usize) -> bool {
    let mut start = index;
    while start >= 3
        && is_punct(tokens.get(start - 1), ':')
        && is_punct(tokens.get(start - 2), ':')
        && matches!(tokens.get(start - 3), Some(TokenTree::Ident(_)))
    {
        start -= 3;
    }
    start < index
        && matches!(&tokens[start], TokenTree::Ident(ident) if LOCAL_ROOTS.contains(&unraw(ident).as_str()))
}

fn tokens_of(file: &Path) -> Result<TokenStream, String> {
    let source =
        fs::read_to_string(file).map_err(|error| format!("{}: {error}", file.display()))?;
    TokenStream::from_str(&source).map_err(|error| format!("{}: {error}", file.display()))
}

/// Every `.rs` file in a crate's directory. Only the crate root's `target`
/// and nested packages (fixture workspaces) are skipped here; a file of
/// theirs that the crate loads is still reached through its module tree.
fn rust_files(directory: &Path, top: bool, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in
        fs::read_dir(directory).map_err(|error| format!("{}: {error}", directory.display()))?
    {
        let entry = entry.map_err(|error| error.to_string())?;
        let path = entry.path();
        let kind = entry.file_type().map_err(|error| error.to_string())?;
        let rust = path.extension().is_some_and(|extension| extension == "rs");
        // A symlink is reached, if at all, through the module tree, which
        // refuses to follow it.
        if kind.is_dir() {
            let skipped =
                (top && entry.file_name() == "target") || path.join("Cargo.toml").exists();
            if !skipped {
                rust_files(&path, false, out)?;
            }
        } else if kind.is_file() && rust {
            out.push(path);
        }
    }
    Ok(())
}

/// One crate's sources: each file the crate compiles or holds, whether any
/// production path reaches it, and what it loads and binds.
struct CrateSources {
    files: BTreeMap<PathBuf, (bool, FileShape)>,
    /// Loads (`#[path]`, `include!`) of code outside the census: outside
    /// `crates/`, through a symlink, or a computed `include!` path.
    external: u64,
}

/// Follow the module tree from every Cargo target root: `mod`, `#[path]`,
/// `cfg_attr` paths and `include!`, wherever they lead inside `crates/`.
/// A file is production when any production root reaches it through live
/// code. A file of the crate that no root reaches is production unless it
/// sits in a test, example or bench target directory: no file name exempts
/// code.
fn crate_sources(root: &Path, manifest: &Manifest) -> Result<CrateSources, String> {
    let mut shapes: BTreeMap<PathBuf, FileShape> = BTreeMap::new();
    let mut production: BTreeMap<PathBuf, bool> = BTreeMap::new();
    let mut pending: Vec<(PathBuf, bool)> = manifest.roots.clone();
    let mut external = 0;
    let mut counted: BTreeSet<PathBuf> = BTreeSet::new();
    while let Some((file, live)) = pending.pop() {
        let file = contained(root, &file, "source file")?;
        if production.get(&file).is_some_and(|known| *known || !live) {
            continue;
        }
        production.insert(file.clone(), live);
        if !shapes.contains_key(&file) {
            let mut scan = SourceScan::new(None, &file);
            scan.walk(tokens_of(&file)?, true);
            shapes.insert(file.clone(), scan.shape);
        }
        let shape = &shapes[&file];
        // Each escaping load counts once per file, whether or not its
        // target exists in this tree (a base archive holds `crates/` only).
        let first_visit = counted.insert(file.clone());
        if first_visit {
            external += shape.opaque_includes;
        }
        for (candidates, reached_live) in &shape.loads {
            let escapes = candidates
                .iter()
                .any(|candidate| contained(root, candidate, "module file").is_err());
            if escapes {
                external += u64::from(first_visit);
                continue;
            }
            for candidate in candidates {
                if candidate.is_file() {
                    pending.push((candidate.clone(), live && *reached_live));
                }
            }
        }
    }
    let mut unreached = Vec::new();
    rust_files(&manifest.directory, true, &mut unreached)?;
    for file in unreached {
        let file = normalized(&file);
        if production.contains_key(&file) {
            continue;
        }
        let relative = file.strip_prefix(&manifest.directory).unwrap_or(&file);
        let test_target = relative.components().next().is_some_and(|top| {
            matches!(
                top.as_os_str().to_str(),
                Some("tests" | "examples" | "benches")
            )
        });
        let mut scan = SourceScan::new(None, &file);
        scan.walk(tokens_of(&file)?, true);
        shapes.insert(file.clone(), scan.shape);
        production.insert(file, !test_target);
    }
    Ok(CrateSources {
        external,
        files: production
            .into_iter()
            .map(|(file, live)| {
                let shape = shapes.remove(&file).unwrap_or_default();
                (file, (live, shape))
            })
            .collect(),
    })
}

/// What `manifest`'s sources may call the personality before any `use` of
/// their own is read.
fn names_of<'a>(
    policy: &'a Policy,
    resolver: &'a Resolver<'a>,
    manifest: &Manifest,
    personality_names: &Bindings,
    exports: &'a BTreeMap<String, BTreeSet<String>>,
) -> Names<'a> {
    let mut roots = personality_names.clone();
    let mut exporting = BTreeMap::new();
    for (key, real, _) in &manifest.edges {
        if policy.named_as_personality(real) {
            roots.insert(rust_name(key), crate_root(real));
        }
        if let Some((package, exported)) = exports.get_key_value(real) {
            exporting.insert(rust_name(key), (package.as_str(), exported));
        }
    }
    Names {
        policy,
        resolver,
        roots,
        file: Bindings::new(),
        crate_wide: Bindings::new(),
        exports: exporting,
    }
}

/// Count every family for the tree at `root` under `policy`.
/// Both layers' counters for the tree at `root`: layer 1 from the resolved
/// graph, layer 2 from the source census. The policy's own lists are
/// counted by the caller, from the policy of the side being counted.
pub fn census(root: &Path, policy: &Policy) -> Result<Tally, String> {
    census_of(root, &graph::Graph::of(root)?, policy)
}

fn census_of(root: &Path, graph: &graph::Graph, policy: &Policy) -> Result<Tally, String> {
    let root = &fs::canonicalize(root).map_err(|error| format!("{}: {error}", root.display()))?;
    let mut counts = Counts::new();
    let manifests = manifests(root)?;
    let mut sources = BTreeMap::new();
    for manifest in &manifests {
        sources.insert(manifest.package.clone(), crate_sources(root, manifest)?);
    }
    for manifest in &manifests {
        let external = sources[&manifest.package].external;
        if external != 0 {
            counts.insert((Family::ExternalPath, manifest.package.clone()), external);
        }
    }
    // Personality and binder names as source writes them: package and
    // library name, plus each crate's own keys for its edges onto them.
    let resolver = Resolver::new(root, &manifests);
    let mut personality_names = Bindings::new();
    for manifest in &manifests {
        if policy.named_as_personality(&manifest.package) {
            for name in [
                Some(rust_name(&manifest.package)),
                manifest.lib_name.clone(),
            ] {
                personality_names.extend(name.map(|name| (name, crate_root(&manifest.package))));
            }
        }
    }
    // A crate's exported personality names, to a fixed point across the
    // dependency graph (re-exports of re-exports).
    let mut exports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut bound: BTreeMap<String, Bindings> = BTreeMap::new();
    loop {
        let mut changed = false;
        for manifest in &manifests {
            let mut names = names_of(policy, &resolver, manifest, &personality_names, &exports);
            let exported = names.bind(&sources[&manifest.package]);
            bound.insert(manifest.package.clone(), names.crate_wide);
            if !exported.is_empty() && exports.get(&manifest.package) != Some(&exported) {
                exports.insert(manifest.package.clone(), exported);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for manifest in &manifests {
        let personality = !policy.personality_exempt(&manifest.package);
        let backend = !policy.backend_exempt(&manifest.package);
        if !personality && !backend {
            continue;
        }
        let mut names = names_of(policy, &resolver, manifest, &personality_names, &exports);
        names.crate_wide = bound.remove(&manifest.package).unwrap_or_default();
        let mut total = SourceCounts::default();
        for (file, (live, shape)) in &sources[&manifest.package].files {
            if personality {
                names.enter_file(shape);
            }
            let mut scan = SourceScan::new(personality.then_some(&names), file);
            scan.walk(tokens_of(file)?, backend && *live);
            total.personality_refs += scan.counts.personality_refs;
            total.backend_cfgs += scan.counts.backend_cfgs;
            total.backend_items += scan.counts.backend_items;
        }
        for (family, count) in [
            (Family::PersonalityRef, total.personality_refs),
            (Family::BackendCfg, total.backend_cfgs),
            (Family::BackendItem, total.backend_items),
        ] {
            if count != 0 {
                counts.insert((family, manifest.package.clone()), count);
            }
        }
    }
    let mut tally = Tally {
        counts,
        items: Items::new(),
    };
    tally.add_items(graph.items(policy));
    Ok(tally)
}

fn admission_key(admission: &NeutralDebtAdmission) -> Result<(Family, String), String> {
    let family = Family::parse(&admission.family)
        .ok_or_else(|| format!("neutral debt admission names no family: {admission:?}"))?;
    if admission.crate_name.is_empty()
        || admission.issue == 0
        || admission.ceiling == 0
        || admission.reason.trim().len() < 16
    {
        return Err(format!(
            "neutral debt admission needs a crate, a ceiling, a reason and a retiring issue: {admission:?}"
        ));
    }
    Ok((family, admission.crate_name.clone()))
}

/// Every count may only fall, and no layer-1 item may appear that the base
/// lacks. A rise needs an admission this change adds: one inherited from
/// the base's file has already been spent.
pub fn ratchet(
    base: &Tally,
    head: &Tally,
    admissions: &[NeutralDebtAdmission],
    inherited: &[NeutralDebtAdmission],
) -> Result<(), String> {
    let none = BTreeSet::new();
    let fresh = |key: &(Family, String)| -> Vec<&Item> {
        let old = base.items.get(key).unwrap_or(&none);
        head.items
            .get(key)
            .unwrap_or(&none)
            .difference(old)
            .collect()
    };
    let mut admitted: BTreeMap<(Family, String), u64> = BTreeMap::new();
    let mut listed = BTreeSet::new();
    for admission in admissions {
        let key = admission_key(admission)?;
        if !listed.insert(key.clone()) {
            return Err(format!(
                "neutral debt admission listed twice: {admission:?}"
            ));
        }
        if inherited.contains(admission) || key.0.is_membership() {
            continue;
        }
        let old = base.counts.get(&key).copied().unwrap_or(0);
        let new = head.counts.get(&key).copied().unwrap_or(0);
        if (new <= old && fresh(&key).is_empty()) || new > admission.ceiling {
            return Err(format!(
                "stale neutral debt admission: {} for {} admits up to {}, but the count goes {old} -> {new} \
                 with no new item",
                admission.family, admission.crate_name, admission.ceiling
            ));
        }
        admitted.insert(key, admission.ceiling);
    }
    let mut grown = Vec::new();
    for (key, new) in &head.counts {
        let old = base.counts.get(key).copied().unwrap_or(0);
        let items = fresh(key);
        if (*new > old || !items.is_empty())
            && admitted.get(key).is_none_or(|ceiling| new > ceiling)
        {
            grown.push(format!("  {} for {}: {old} -> {new}", key.0.name(), key.1));
            grown.extend(items.iter().map(|item| format!("    new: {item}")));
        }
    }
    if grown.is_empty() {
        return Ok(());
    }
    Err(format!(
        "neutral debt grew (#3734):\n{}\nMove the code to the shared path instead. If it truly cannot, add a \
         `neutral_debt_admissions` entry (family, crate_name, ceiling, reason, retiring issue) to \
         scripts/migrate/authority-moves.json",
        grown.join("\n")
    ))
}

/// Membership is ratcheted by change, not by count, and keyed on package
/// identity: a crate is the member in its base directory and the member
/// with its base name, so renaming or moving a crate keeps its side. A crate
/// that changes side (onto any list, off any list, or between lists) needs
/// an admission this change adds, naming the side it moves to
/// (`personality_side`, `binder_side`, `backend_side` or `neutral_side`). A
/// personality crate or binder that leaves the workspace needs a
/// `neutral_side` admission under its base name. A crate the base did not
/// have may join `neutral_crates` freely: that exempts nothing.
fn membership(
    identity: &Identity,
    head: &Policy,
    base: &Policy,
    admissions: &[NeutralDebtAdmission],
    inherited: &[NeutralDebtAdmission],
) -> Result<(), String> {
    let mut moved = BTreeSet::new();
    let mut unadmitted = Vec::new();
    let fresh: BTreeSet<(Family, String)> = admissions
        .iter()
        .filter(|admission| !inherited.contains(admission))
        .map(admission_key)
        .collect::<Result<_, _>>()?;
    let mut change = |shown: String, old: Option<Side>, new: &str, key: (Family, String)| {
        if !fresh.contains(&key) {
            unadmitted.push(format!(
                "  {shown}: {} -> {new}",
                old.map_or("unlisted", |side| side.family().name()),
            ));
        }
        moved.insert(key);
    };
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for name in identity.base.keys() {
        let old = base.side(name);
        let counterparts = identity.counterparts(name);
        if counterparts.is_empty() {
            if matches!(old, Some(Side::Personality | Side::Binder)) {
                change(
                    format!("{name} (removed)"),
                    old,
                    "removed",
                    (Family::NeutralSide, name.clone()),
                );
            }
            continue;
        }
        for head_name in counterparts {
            seen.insert(head_name);
            let Some(new) = head.side(head_name) else {
                continue; // `classify` already refused a member on no list.
            };
            if old == Some(new) || (old.is_none() && new == Side::Neutral) {
                continue;
            }
            let shown = if head_name == name {
                name.clone()
            } else {
                format!("{head_name} (was {name})")
            };
            change(
                shown,
                old,
                new.family().name(),
                (new.family(), head_name.to_owned()),
            );
        }
    }
    for name in identity
        .head
        .keys()
        .filter(|name| !seen.contains(name.as_str()))
    {
        match head.side(name) {
            None | Some(Side::Neutral) => {}
            Some(new) => change(
                name.clone(),
                None,
                new.family().name(),
                (new.family(), name.clone()),
            ),
        }
    }
    for key in fresh.iter().filter(|key| key.0.is_membership()) {
        if !moved.contains(key) {
            return Err(format!(
                "stale neutral debt admission: {} for {} admits a change of side this change does not make",
                key.0.name(),
                key.1
            ));
        }
    }
    if unadmitted.is_empty() {
        return Ok(());
    }
    Err(format!(
        "neutral debt membership changed (#3734):\n{}\nA change of side needs a `neutral_debt_admissions` entry \
         naming the new side (family `<side>_side`, crate_name, ceiling 1, reason, retiring issue) in \
         scripts/migrate/authority-moves.json",
        unadmitted.join("\n")
    ))
}

/// Every load the compiler made from outside a crate's directory, and every
/// crate the gate host could not build, must be listed in the policy file.
fn check_loads(loads: &graph::Loads, policy: &Policy) -> Result<(), String> {
    let listed: BTreeSet<(String, String)> = policy
        .external_loads
        .iter()
        .map(|load| (load.crate_name.clone(), load.file.clone()))
        .collect();
    let mut problems: Vec<String> = loads
        .outside
        .difference(&listed)
        .map(|(name, file)| format!("  {name} reads {file}"))
        .collect();
    problems.extend(
        loads
            .unread
            .iter()
            .map(|unit| format!("  {unit}, so its loads are unread")),
    );
    problems.extend(
        loads
            .unbuilt
            .iter()
            .filter(|name| !policy.is_unbuilt(name))
            .map(|name| {
                format!("  {name} did not build on the gate host, so its loads are unread")
            }),
    );
    // A listed entry the compiler no longer needs would pre-admit the load
    // or the gap it names, so it must go (only where it can be read).
    problems.extend(
        listed
            .difference(&loads.outside)
            .filter(|(name, _)| !loads.unbuilt.contains(name))
            .map(|(name, file)| {
                format!("  stale `external_loads` entry: {name} no longer reads {file}")
            }),
    );
    problems.extend(
        policy
            .gate_host_unbuilt
            .iter()
            .map(|unbuilt| &unbuilt.crate_name)
            .filter(|name| !loads.unbuilt.contains(*name))
            .map(|name| {
                format!("  stale `gate_host_unbuilt` entry: {name} builds on the gate host")
            }),
    );
    if problems.is_empty() {
        return Ok(());
    }
    Err(format!(
        "neutral debt: the compiler read code the policy does not list (#3734):\n{}\nMove the code into the \
         crate that compiles it. If it truly cannot move, list it under `external_loads` (or \
         `gate_host_unbuilt`) in {POLICY_PATH}; that list is ratcheted, so the change needs a \
         `neutral_debt_admissions` entry.",
        problems.join("\n")
    ))
}

fn head_policy(root: &Path) -> Result<Policy, String> {
    let path = root.join(POLICY_PATH);
    Policy::parse(
        &fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?,
    )
}

/// Count the base from its own sources, with the head's scanner. The base's
/// own policy supplies its exemption membership; a base from before the
/// policy existed is the first admission and takes the head's.
fn base_policy(root: &Path, base: &str) -> Result<Option<Policy>, String> {
    let listed =
        crate::command::run_checked("git", ["ls-tree", base, "--", POLICY_PATH], Some(root))
            .map_err(|error| error.to_string())?;
    if listed.stdout.trim().is_empty() {
        return Ok(None);
    }
    let text = crate::command::run_checked(
        "git",
        ["show", &format!("{base}:{POLICY_PATH}")],
        Some(root),
    )
    .map_err(|error| error.to_string())?;
    Policy::parse(&text.stdout).map(Some)
}

/// The base tree as Cargo and the census need it: the workspace and lock
/// file, Cargo's config, every manifest (a path dependency may live outside
/// `crates/`) and every Rust source Cargo discovers targets from.
fn base_tree(root: &Path, base: &str) -> Result<tempfile::TempDir, String> {
    let top = crate::command::run_checked("git", ["ls-tree", "--name-only", base], Some(root))
        .map_err(|error| error.to_string())?;
    let mut pathspecs = vec![
        "Cargo.toml".to_owned(),
        "crates".to_owned(),
        ":(glob)**/Cargo.toml".to_owned(),
        ":(glob)**/*.rs".to_owned(),
    ];
    // An unmatched pathspec fails the archive, so name these only if present.
    pathspecs.extend(
        top.stdout
            .lines()
            .filter(|name| matches!(*name, "Cargo.lock" | ".cargo"))
            .map(str::to_owned),
    );
    let archive = std::process::Command::new("git")
        .args(["archive", base, "--"])
        .args(&pathspecs)
        .current_dir(root)
        .output()
        .map_err(|error| error.to_string())?;
    if !archive.status.success() {
        return Err(format!(
            "cannot read neutral debt base sources: {}",
            String::from_utf8_lossy(&archive.stderr)
        ));
    }
    let temporary = tempfile::tempdir().map_err(|error| error.to_string())?;
    tar::Archive::new(archive.stdout.as_slice())
        .unpack(temporary.path())
        .map_err(|error| error.to_string())?;
    Ok(temporary)
}

/// Totals per family, for the summary line.
fn totals(counts: &Counts) -> String {
    Family::ALL
        .into_iter()
        .filter(|family| !family.is_membership())
        .map(|family| {
            let (crates, total) = counts
                .iter()
                .filter(|((counted, _), _)| *counted == family)
                .fold((0, 0), |(crates, total), (_, count)| {
                    (crates + 1, total + count)
                });
            format!("{} {total} in {crates} crate(s)", family.name())
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// One `family crate count` line per nonzero counter.
pub fn list(root: &Path) -> Result<Vec<String>, String> {
    let policy = head_policy(root)?;
    let mut tally = census(root, &policy)?;
    tally.add_items(policy.listed_items());
    Ok(tally
        .counts
        .into_iter()
        .map(|((family, name), count)| format!("{} {name} {count}", family.name()))
        .collect())
}

pub fn check(root: &Path, base: Option<&str>) -> Result<(), String> {
    let base =
        crate::authority_debt::comparison_base(root, base).map_err(|error| error.to_string())?;
    let policy = head_policy(root)?;
    let graph = graph::Graph::of(root)?;
    let outside = graph.members_outside_crates();
    if !outside.is_empty() {
        return Err(format!(
            "neutral debt: workspace members outside crates/ are not counted by the source census: {}",
            outside.join(", ")
        ));
    }
    policy.classify(&graph.members())?;
    let moves = DebtMoves::load(root)?;
    let mut listed = BTreeSet::new();
    for admission in &moves.neutral_debt_admissions {
        if !listed.insert(admission_key(admission)?) {
            return Err(format!(
                "neutral debt admission listed twice: {admission:?}"
            ));
        }
    }
    // Every finding of both layers is reported together, so a change that
    // trips a source counter, or that the source census refuses to read,
    // still gets the compiler's verdict on its loads.
    let mut failures = Vec::new();
    let head = census_of(root, &graph, &policy)
        .map(|mut head| {
            head.add_items(policy.listed_items());
            head
        })
        .map_err(|failure| failures.push(failure))
        .ok();
    if let (Some(base), Some(head)) = (&base, &head) {
        let inherited = DebtMoves::load_at(root, base)?;
        // A base from before the policy existed is the first admission: its
        // lists and membership are this change's to set.
        let base_policy = base_policy(root, base)?;
        let tree = base_tree(root, base)?;
        let base_graph = graph::Graph::of(tree.path())?;
        let identity = Identity {
            base: base_graph.member_identities(),
            head: graph.member_identities(),
        };
        if let Some(base_policy) = &base_policy
            && let Err(failure) = membership(
                &identity,
                &policy,
                base_policy,
                &moves.neutral_debt_admissions,
                &inherited.neutral_debt_admissions,
            )
        {
            failures.push(failure);
        }
        // The base is counted with the head's sides, written in the base's
        // names, and its counters carried to the head's names, so a change
        // of side or a rename moves no counter; a change of side itself is
        // admitted above.
        let view = policy.view(&identity, base_policy.as_ref());
        let rename = |name: &str| identity.rename(name);
        let mut old = census_of(tree.path(), &base_graph, &view)?;
        if let Some(base_policy) = &base_policy {
            old.add_items(base_policy.listed_items());
        }
        let mut old = old.renamed(&rename);
        if base_policy.is_none() {
            old.add_items(policy.listed_items());
        }
        match ratchet(
            &old,
            head,
            &moves.neutral_debt_admissions,
            &inherited.neutral_debt_admissions,
        ) {
            Ok(()) => println!("neutral debt PR-base ratchet passed ({base})"),
            Err(failure) => failures.push(failure),
        }
    } else if head.is_some() {
        println!("neutral debt delta: no base provided; delta ratchet not applicable");
    }
    // The compiler's own account of what it read. `=0` is the opt-out for
    // the tests that drive the counters on a copy of the real tree.
    if std::env::var("CARRICK_NEUTRAL_DEBT_LOADS").as_deref() == Ok("0") {
        println!("neutral debt: compiler loads not checked (CARRICK_NEUTRAL_DEBT_LOADS=0)");
    } else {
        match check_loads(
            &graph::loads(root, &graph, &policy.gate_host_features)?,
            &policy,
        ) {
            Ok(()) => println!("neutral debt: compiler loads match {POLICY_PATH}"),
            Err(failure) => failures.push(failure),
        }
    }
    if let Some(head) = &head {
        println!("neutral debt: {}", totals(&head.counts));
    }
    if failures.is_empty() {
        return Ok(());
    }
    Err(failures.join("\n"))
}

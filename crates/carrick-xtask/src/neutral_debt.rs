//! Base-relative ratchet for personality and backend debt in neutral crates
//! (#3734).
//!
//! The shared kernel is meant to be personality-neutral and single-lane, but
//! the split is unfinished: neutral crates still depend on and name the Linux
//! personality, and still carry ISA- and backend-selected arms. This check
//! stops each of those counts from growing while the cuts land. It counts,
//! per workspace crate, from source alone:
//!
//! - `personality_edge`: declared Cargo dependency edges (normal, dev, build;
//!   any target table) onto a personality crate;
//! - `personality_reach`: 1 when the crate reaches a personality crate through
//!   its own edges of any kind and the normal/build closure behind them;
//! - `personality_ref`: source references to a personality crate (one per
//!   imported `use` leaf, one per other path mention, and each use of a
//!   file-local `as` alias of the crate or one of its modules), tests
//!   included. A glob import counts once, whatever it brings in;
//! - `backend_cfg`: production `cfg` predicates that select on `target_arch`
//!   or on a backend/ISA-named feature;
//! - `backend_item`: production items (`mod`, `fn`, types, constants) whose
//!   name carries an ISA or backend word.
//!
//! Personality crates and their binders are exempt from the personality
//! families; ISA and backend crates are exempt from the backend families. The
//! exemption lists live in [`POLICY_PATH`] and are ratcheted too
//! (`personality_side`, `backend_side`), so a crate cannot leave the census
//! by being reclassified.
//!
//! There is no ceilings file: the base is counted from its own sources with
//! the head's scanner and policy, so retired debt leaves no room to add it
//! back. A count rises only through a `neutral_debt_admissions` entry in
//! `scripts/migrate/authority-moves.json` that this change adds, naming the
//! family, the crate, the admitted ceiling, a reason and the retiring issue.

use crate::debt_moves::{DebtMoves, NeutralDebtAdmission};
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

pub const POLICY_PATH: &str = "scripts/migrate/neutral-debt-policy.json";

/// The neutral API crate is named like a personality and is not one.
const NEUTRAL_API: &str = "carrick-personality-api";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    PersonalityEdge,
    PersonalityReach,
    PersonalityRef,
    BackendCfg,
    BackendItem,
    PersonalitySide,
    BackendSide,
}

impl Family {
    const ALL: [Self; 7] = [
        Self::PersonalityEdge,
        Self::PersonalityReach,
        Self::PersonalityRef,
        Self::BackendCfg,
        Self::BackendItem,
        Self::PersonalitySide,
        Self::BackendSide,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::PersonalityEdge => "personality_edge",
            Self::PersonalityReach => "personality_reach",
            Self::PersonalityRef => "personality_ref",
            Self::BackendCfg => "backend_cfg",
            Self::BackendItem => "backend_item",
            Self::PersonalitySide => "personality_side",
            Self::BackendSide => "backend_side",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|family| family.name() == name)
    }
}

pub type Counts = BTreeMap<(Family, String), u64>;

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
}

impl Policy {
    fn parse(text: &str) -> Result<Self, String> {
        let policy: Self =
            serde_json::from_str(text).map_err(|error| format!("{POLICY_PATH}: {error}"))?;
        if policy.schema != 1 {
            return Err("unknown neutral debt policy schema".to_owned());
        }
        for list in [
            &policy.personality_crates,
            &policy.personality_binders,
            &policy.backend_crates,
        ] {
            let unique: BTreeSet<_> = list.iter().collect();
            if unique.len() != list.len() || list.iter().any(String::is_empty) {
                return Err("neutral debt policy lists a crate twice or an empty name".to_owned());
            }
        }
        if policy
            .personality_crates
            .iter()
            .any(|name| policy.personality_binders.contains(name) || name == NEUTRAL_API)
        {
            return Err(
                "a personality crate cannot also be a binder or the neutral API".to_owned(),
            );
        }
        Ok(policy)
    }

    fn is_personality(&self, package: &str) -> bool {
        // An out-of-tree personality is caught by name; in-tree ones are listed.
        self.personality_crates.iter().any(|name| name == package)
            || (package.contains("personality") && package != NEUTRAL_API)
    }

    fn personality_exempt(&self, package: &str) -> bool {
        self.is_personality(package) || self.personality_binders.iter().any(|name| name == package)
    }

    fn backend_exempt(&self, package: &str) -> bool {
        self.backend_crates.iter().any(|name| name == package)
    }

    /// The exemptions as counters, so membership is ratcheted as well: every
    /// listed crate, and every crate of the tree that is a personality by
    /// name alone.
    fn membership(&self, manifests: &[Manifest]) -> Counts {
        let mut counts = Counts::new();
        let by_name = manifests
            .iter()
            .map(|manifest| &manifest.package)
            .filter(|package| self.is_personality(package));
        for name in self
            .personality_crates
            .iter()
            .chain(&self.personality_binders)
            .chain(by_name)
        {
            counts.insert((Family::PersonalitySide, name.clone()), 1);
        }
        for name in &self.backend_crates {
            counts.insert((Family::BackendSide, name.clone()), 1);
        }
        counts
    }
}

fn rust_name(package: &str) -> String {
    package.replace('-', "_")
}

struct Manifest {
    package: String,
    directory: PathBuf,
    /// (dependency key as written, real package name, kind).
    edges: BTreeSet<(String, String, &'static str)>,
}

fn dependency_tables<'a>(manifest: &'a toml::Table) -> Vec<(&'static str, &'a toml::Table)> {
    const KINDS: [(&str, &str); 3] = [
        ("dependencies", "normal"),
        ("dev-dependencies", "dev"),
        ("build-dependencies", "build"),
    ];
    let mut tables = Vec::new();
    let mut collect = |table: &'a toml::Table| {
        for (key, kind) in KINDS {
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
    Ok(Some(Manifest {
        package: package.to_owned(),
        directory: path.parent().unwrap_or(Path::new(".")).to_path_buf(),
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
    let workspace = workspace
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
            && let Some(manifest) = read_manifest(&path, workspace)?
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

fn dependency_counts(manifests: &[Manifest], policy: &Policy, counts: &mut Counts) {
    // Fixed point over the normal/build closure: a dev edge counts for the
    // crate that declares it, never for that crate's dependents.
    let mut shipped: BTreeSet<&str> = BTreeSet::new();
    loop {
        let before = shipped.len();
        for manifest in manifests {
            if manifest.edges.iter().any(|(_, real, kind)| {
                *kind != "dev" && (policy.is_personality(real) || shipped.contains(real.as_str()))
            }) || policy.is_personality(&manifest.package)
            {
                shipped.insert(&manifest.package);
            }
        }
        if shipped.len() == before {
            break;
        }
    }
    for manifest in manifests {
        if policy.personality_exempt(&manifest.package) {
            continue;
        }
        let direct: BTreeSet<_> = manifest
            .edges
            .iter()
            .filter(|(_, real, _)| policy.is_personality(real))
            .map(|(_, real, kind)| (real, kind))
            .collect();
        if !direct.is_empty() {
            counts.insert(
                (Family::PersonalityEdge, manifest.package.clone()),
                direct.len() as u64,
            );
        }
        if manifest
            .edges
            .iter()
            .any(|(_, real, _)| policy.is_personality(real) || shipped.contains(real.as_str()))
        {
            counts.insert((Family::PersonalityReach, manifest.package.clone()), 1);
        }
    }
}

/// Lowercase words of a snake- or camel-case identifier or feature name.
/// An acronym run ends where a capitalised word starts: `KVMSlot` is
/// `kvm`, `slot`. Digits stay with the word they follow: `X86Frame`.
fn words(name: &str) -> Vec<String> {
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

fn predicate_selects_backend(tokens: &[TokenTree]) -> bool {
    tokens.iter().enumerate().any(|(index, token)| match token {
        TokenTree::Ident(ident) if ident == "target_arch" => true,
        TokenTree::Ident(ident) if ident == "feature" && is_punct(tokens.get(index + 1), '=') => {
            matches!(tokens.get(index + 2), Some(TokenTree::Literal(literal))
                if feature_names_backend(literal.to_string().trim_matches('"')))
        }
        TokenTree::Group(group) => {
            predicate_selects_backend(&group.stream().into_iter().collect::<Vec<_>>())
        }
        _ => false,
    })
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

/// Leaves of a `use` group: `{A, b::{C, D}, e::*}` imports four items.
fn use_leaves(group: TokenStream) -> u64 {
    let mut leaves = 0;
    let mut pending = false;
    for token in group {
        match token {
            TokenTree::Punct(punct) if punct.as_char() == ',' => {
                leaves += u64::from(pending);
                pending = false;
            }
            TokenTree::Group(inner) if inner.delimiter() == Delimiter::Brace => {
                leaves += use_leaves(inner.stream());
                pending = false;
            }
            _ => pending = true,
        }
    }
    leaves + u64::from(pending)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct SourceCounts {
    personality_refs: u64,
    backend_cfgs: u64,
    backend_items: u64,
}

struct SourceScan<'a> {
    personality_names: &'a BTreeSet<String>,
    /// `use personality as name;` in this file: `name` is the personality.
    aliases: BTreeSet<String>,
    counts: SourceCounts,
}

const ITEM_KEYWORDS: [&str; 9] = [
    "mod", "fn", "struct", "enum", "trait", "type", "const", "static", "union",
];

impl SourceScan<'_> {
    /// `production` is false inside test-only code: references still count,
    /// backend arms do not (a test may drive one ISA on purpose).
    fn walk(&mut self, stream: TokenStream, mut production: bool) {
        let tokens: Vec<TokenTree> = stream.into_iter().collect();
        let mut index = 0;
        // Tokens of the item a test-only attribute applies to.
        let mut test_item = false;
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
                        } else if live {
                            self.attribute(&body);
                        }
                        self.walk(group.stream(), false);
                        index = at + 1;
                        continue;
                    }
                }
                TokenTree::Punct(punct) if punct.as_char() == ';' => test_item = false,
                TokenTree::Group(group) => {
                    self.walk(group.stream(), live);
                    if group.delimiter() == Delimiter::Brace {
                        test_item = false;
                    }
                }
                TokenTree::Ident(ident) => {
                    let name = ident.to_string();
                    if name == "cfg"
                        && is_punct(tokens.get(index + 1), '!')
                        && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                    {
                        let predicate: Vec<TokenTree> = group.stream().into_iter().collect();
                        if live && predicate_selects_backend(&predicate) {
                            self.counts.backend_cfgs += 1;
                        }
                        index += 3;
                        continue;
                    }
                    if live && ITEM_KEYWORDS.contains(&name.as_str()) {
                        let mut next = index + 1;
                        if matches!(tokens.get(next), Some(TokenTree::Ident(word)) if word == "mut")
                        {
                            next += 1;
                        }
                        if let Some(TokenTree::Ident(item)) = tokens.get(next)
                            && names_backend(&item.to_string())
                        {
                            self.counts.backend_items += 1;
                        }
                    }
                    if self.personality_names.contains(&name) || self.aliases.contains(&name) {
                        index = self.reference(&tokens, index + 1);
                        continue;
                    }
                }
                _ => {}
            }
            index += 1;
        }
    }

    fn attribute(&mut self, body: &[TokenTree]) {
        let [TokenTree::Ident(ident), TokenTree::Group(group)] = body else {
            return;
        };
        let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
        let predicate = if ident == "cfg" {
            &arguments[..]
        } else if ident == "cfg_attr" {
            // Only the condition selects; the applied attribute is walked.
            let end = arguments
                .iter()
                .position(|token| is_punct(Some(token), ','))
                .unwrap_or(arguments.len());
            &arguments[..end]
        } else {
            return;
        };
        if predicate_selects_backend(predicate) {
            self.counts.backend_cfgs += 1;
        }
    }

    /// Count one mention of a personality crate; `index` is just past its
    /// name. Returns the index to resume at.
    fn reference(&mut self, tokens: &[TokenTree], mut index: usize) -> usize {
        loop {
            if !(is_punct(tokens.get(index), ':') && is_punct(tokens.get(index + 1), ':')) {
                self.counts.personality_refs += 1;
                if matches!(tokens.get(index), Some(TokenTree::Ident(word)) if word == "as")
                    && let Some(TokenTree::Ident(alias)) = tokens.get(index + 1)
                    && alias != "_"
                {
                    self.aliases.insert(alias.to_string());
                    return index + 2;
                }
                return index;
            }
            match tokens.get(index + 2) {
                Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace => {
                    self.counts.personality_refs += use_leaves(group.stream()).max(1);
                    return index + 3;
                }
                Some(TokenTree::Ident(_)) => index += 3,
                _ => {
                    self.counts.personality_refs += 1;
                    return index + 2;
                }
            }
        }
    }
}

fn scan_source(
    source: &str,
    personality_names: &BTreeSet<String>,
    production: bool,
) -> Result<SourceCounts, String> {
    let stream = TokenStream::from_str(source).map_err(|error| error.to_string())?;
    let mut scan = SourceScan {
        personality_names,
        aliases: BTreeSet::new(),
        counts: SourceCounts::default(),
    };
    scan.walk(stream, production);
    Ok(scan.counts)
}

fn rust_files(directory: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in
        fs::read_dir(directory).map_err(|error| format!("{}: {error}", directory.display()))?
    {
        let entry = entry.map_err(|error| error.to_string())?;
        let path = entry.path();
        let kind = entry.file_type().map_err(|error| error.to_string())?;
        if kind.is_dir() {
            // A nested manifest is a separate crate (fixture workspaces); a
            // directory is never skipped for its name alone.
            if entry.file_name() != "target" && !path.join("Cargo.toml").exists() {
                rust_files(&path, out)?;
            }
        } else if kind.is_file() && path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// The file rule of `terminal_custody::production_files`, plus Cargo's own
/// top-level `benches` and `examples` targets. `relative` is under the crate.
fn is_production_file(relative: &Path) -> bool {
    let top = relative.components().next();
    !relative.components().any(|component| {
        matches!(
            component.as_os_str().to_str(),
            Some("tests" | "test_support")
        )
    }) && !top.is_some_and(|top| top.as_os_str() == "benches" || top.as_os_str() == "examples")
        && !relative.file_name().is_some_and(|name| {
            let name = name.to_string_lossy();
            name.ends_with("_tests.rs") || name == "tests.rs" || name == "test_support.rs"
        })
}

/// Count every family for the tree at `root` under `policy`.
pub fn census(root: &Path, policy: &Policy) -> Result<Counts, String> {
    let manifests = manifests(root)?;
    let mut counts = policy.membership(&manifests);
    dependency_counts(&manifests, policy, &mut counts);
    for manifest in &manifests {
        let personality = !policy.personality_exempt(&manifest.package);
        let backend = !policy.backend_exempt(&manifest.package);
        if !personality && !backend {
            continue;
        }
        // Canonical names, plus this crate's own renames of a personality.
        let mut names: BTreeSet<String> = BTreeSet::new();
        if personality {
            names.extend(policy.personality_crates.iter().map(|name| rust_name(name)));
            names.extend(
                manifest
                    .edges
                    .iter()
                    .filter(|(_, real, _)| policy.is_personality(real))
                    .flat_map(|(key, real, _)| [rust_name(key), rust_name(real)]),
            );
        }
        let mut files = Vec::new();
        rust_files(&manifest.directory, &mut files)?;
        files.sort();
        let mut total = SourceCounts::default();
        for file in files {
            let relative = file.strip_prefix(&manifest.directory).unwrap_or(&file);
            let source = fs::read_to_string(&file)
                .map_err(|error| format!("{}: {error}", file.display()))?;
            let counted = scan_source(&source, &names, backend && is_production_file(relative))
                .map_err(|error| format!("{}: {error}", file.display()))?;
            total.personality_refs += counted.personality_refs;
            total.backend_cfgs += counted.backend_cfgs;
            total.backend_items += counted.backend_items;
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
    Ok(counts)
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

/// Every count may only fall. A rise needs an admission this change adds:
/// one inherited from the base's file has already been spent.
pub fn ratchet(
    base: &Counts,
    head: &Counts,
    admissions: &[NeutralDebtAdmission],
    inherited: &[NeutralDebtAdmission],
) -> Result<(), String> {
    let mut admitted: BTreeMap<(Family, String), u64> = BTreeMap::new();
    let mut listed = BTreeSet::new();
    for admission in admissions {
        let key = admission_key(admission)?;
        if !listed.insert(key.clone()) {
            return Err(format!(
                "neutral debt admission listed twice: {admission:?}"
            ));
        }
        if inherited.contains(admission) {
            continue;
        }
        let old = base.get(&key).copied().unwrap_or(0);
        let new = head.get(&key).copied().unwrap_or(0);
        if new <= old || new > admission.ceiling {
            return Err(format!(
                "stale neutral debt admission: {} for {} admits up to {}, but the count goes {old} -> {new}",
                admission.family, admission.crate_name, admission.ceiling
            ));
        }
        admitted.insert(key, admission.ceiling);
    }
    let mut grown = Vec::new();
    for (key, new) in head {
        let old = base.get(key).copied().unwrap_or(0);
        if *new > old && admitted.get(key).is_none_or(|ceiling| new > ceiling) {
            grown.push(format!("  {} for {}: {old} -> {new}", key.0.name(), key.1));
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

fn head_policy(root: &Path) -> Result<Policy, String> {
    let path = root.join(POLICY_PATH);
    Policy::parse(
        &fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?,
    )
}

/// Count the base from its own sources, with the head's scanner. The base's
/// own policy supplies its exemption membership; a base from before the
/// policy existed is the first admission and takes the head's.
fn base_counts(root: &Path, base: &str, policy: &Policy) -> Result<Counts, String> {
    let archive = std::process::Command::new("git")
        .args(["archive", base, "--", "Cargo.toml", "crates"])
        .current_dir(root)
        .output()
        .map_err(|error| error.to_string())?;
    if !archive.status.success() {
        return Err("cannot read neutral debt base sources".to_owned());
    }
    let temporary = tempfile::tempdir().map_err(|error| error.to_string())?;
    tar::Archive::new(archive.stdout.as_slice())
        .unpack(temporary.path())
        .map_err(|error| error.to_string())?;
    let mut counts = census(temporary.path(), policy)?;
    let listed =
        crate::command::run_checked("git", ["ls-tree", base, "--", POLICY_PATH], Some(root))
            .map_err(|error| error.to_string())?;
    if !listed.stdout.trim().is_empty() {
        let text = crate::command::run_checked(
            "git",
            ["show", &format!("{base}:{POLICY_PATH}")],
            Some(root),
        )
        .map_err(|error| error.to_string())?;
        counts.retain(|(family, _), _| {
            !matches!(family, Family::PersonalitySide | Family::BackendSide)
        });
        counts.extend(Policy::parse(&text.stdout)?.membership(&manifests(temporary.path())?));
    }
    Ok(counts)
}

/// Totals per family, for the summary line.
fn totals(counts: &Counts) -> String {
    Family::ALL
        .into_iter()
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
    Ok(census(root, &head_policy(root)?)?
        .into_iter()
        .map(|((family, name), count)| format!("{} {name} {count}", family.name()))
        .collect())
}

pub fn check(root: &Path, base: Option<&str>) -> Result<(), String> {
    let base =
        crate::authority_debt::comparison_base(root, base).map_err(|error| error.to_string())?;
    let policy = head_policy(root)?;
    let head = census(root, &policy)?;
    let moves = DebtMoves::load(root)?;
    for admission in &moves.neutral_debt_admissions {
        admission_key(admission)?;
    }
    if let Some(base) = base {
        let inherited = DebtMoves::load_at(root, &base)?;
        ratchet(
            &base_counts(root, &base, &policy)?,
            &head,
            &moves.neutral_debt_admissions,
            &inherited.neutral_debt_admissions,
        )?;
        println!("neutral debt PR-base ratchet passed ({base})");
    } else {
        println!("neutral debt delta: no base provided; delta ratchet not applicable");
    }
    println!("neutral debt: {}", totals(&head));
    Ok(())
}

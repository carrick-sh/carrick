//! Executor census and structural ratchet for program #3948 (layer L0, #3950).
//!
//! Measures per-backend production (non-test) lines across executor roles
//! (R1–R14 from design v1 and its cross-vendor critique on #3948), tracks net
//! moves and deletions against `--base <sha>`, and ratchets the four named
//! structural counts so they can only fall:
//!
//! 1. `dispatch_outcome_match` — `DispatchOutcome` match sites outside the
//!    shared lowering;
//! 2. `isa_exit_service_impl` — `IsaExitService` implementors (and reports
//!    their production line size);
//! 3. `service_loop_entry` — per-backend service-loop entry points;
//! 4. `carrier_bypass_entry` — standalone binary and API entry points that
//!    bypass `CarrierExecutor`.
//!
//! Classification uses explicit path and module rules in one data file
//! (`scripts/migrate/executor-census-policy.json`), never heuristics. Raw line
//! counts belong to the trend report only and are never ratcheted; only the
//! named structural counts (and additions to policy exemption lists) are
//! ratcheted, with admissions recorded in `scripts/migrate/authority-moves.json`
//! under `executor_census_admissions`.

use crate::debt_moves::{DebtMoves, ExecutorCensusAdmission};
use crate::terminal_custody::absent_in_production;
use clap::Args;
use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use syn::ext::IdentExt;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};

pub const POLICY_PATH: &str = "scripts/migrate/executor-census-policy.json";

#[derive(Args, Debug, Clone)]
pub struct ExecutorCensusArgs {
    /// Enforce policy completeness and structural-count ratchets against --base.
    #[arg(long)]
    pub check: bool,
    /// Emit machine-readable JSON instead of the human-readable table.
    #[arg(long)]
    pub json: bool,
    /// Actual change-range base; defaults to CARRICK_AUTHORITY_BASE in --check mode.
    #[arg(long)]
    pub base: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    Shared,
    Hvf,
    SoftA64,
    X86Cpl0,
    KvmX86,
    KvmArm,
    SoftX86,
    Bhyve,
    Nvmm,
    Aarch64Shared,
    X86Shared,
    Unclassified,
}

impl Backend {
    pub const ALL: [Self; 12] = [
        Self::Shared,
        Self::Hvf,
        Self::SoftA64,
        Self::X86Cpl0,
        Self::KvmX86,
        Self::KvmArm,
        Self::SoftX86,
        Self::Bhyve,
        Self::Nvmm,
        Self::Aarch64Shared,
        Self::X86Shared,
        Self::Unclassified,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::Hvf => "hvf",
            Self::SoftA64 => "soft_a64",
            Self::X86Cpl0 => "x86_cpl0",
            Self::KvmX86 => "kvm_x86",
            Self::KvmArm => "kvm_arm",
            Self::SoftX86 => "soft_x86",
            Self::Bhyve => "bhyve",
            Self::Nvmm => "nvmm",
            Self::Aarch64Shared => "aarch64_shared",
            Self::X86Shared => "x86_shared",
            Self::Unclassified => "unclassified",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|b| b.as_str() == name)
    }

    pub fn is_backend_specific(self) -> bool {
        !matches!(self, Self::Shared | Self::Unclassified)
    }
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    R1RunLoop,
    R2SyscallRouting,
    R3ZoneIpc,
    R4OwnerMemory,
    R5SeatsAdmission,
    R6TimersKicks,
    R7Signals,
    R8Lifecycle,
    R9Idle,
    R10CarrierTopology,
    R11FatalTerminal,
    R12HostControlDebug,
    R13ShutdownTeardown,
    R14ResidencyDeferred,
}

impl Role {
    pub const ALL: [Self; 14] = [
        Self::R1RunLoop,
        Self::R2SyscallRouting,
        Self::R3ZoneIpc,
        Self::R4OwnerMemory,
        Self::R5SeatsAdmission,
        Self::R6TimersKicks,
        Self::R7Signals,
        Self::R8Lifecycle,
        Self::R9Idle,
        Self::R10CarrierTopology,
        Self::R11FatalTerminal,
        Self::R12HostControlDebug,
        Self::R13ShutdownTeardown,
        Self::R14ResidencyDeferred,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::R1RunLoop => "r1_run_loop",
            Self::R2SyscallRouting => "r2_syscall_routing",
            Self::R3ZoneIpc => "r3_zone_ipc",
            Self::R4OwnerMemory => "r4_owner_memory",
            Self::R5SeatsAdmission => "r5_seats_admission",
            Self::R6TimersKicks => "r6_timers_kicks",
            Self::R7Signals => "r7_signals",
            Self::R8Lifecycle => "r8_lifecycle",
            Self::R9Idle => "r9_idle",
            Self::R10CarrierTopology => "r10_carrier_topology",
            Self::R11FatalTerminal => "r11_fatal_terminal",
            Self::R12HostControlDebug => "r12_host_control_debug",
            Self::R13ShutdownTeardown => "r13_shutdown_teardown",
            Self::R14ResidencyDeferred => "r14_residency_deferred",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Shared,
    Duplicate,
    Mechanics,
    MemoryOwner,
    ProbeBin,
}

impl Kind {
    pub const ALL: [Self; 5] = [
        Self::Shared,
        Self::Duplicate,
        Self::Mechanics,
        Self::MemoryOwner,
        Self::ProbeBin,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::Duplicate => "duplicate",
            Self::Mechanics => "mechanics",
            Self::MemoryOwner => "memory_owner",
            Self::ProbeBin => "probe_bin",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Lib,
    Bin,
    ProbeBin,
    TestSupport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuralFamily {
    DispatchOutcomeMatch,
    IsaExitServiceImpl,
    ServiceLoopEntry,
    CarrierBypassEntry,
    SharedLoweringFile,
    NonExecutorCrate,
    ProbeBinaryFile,
    TrackedRoot,
    NamedServiceLoopEntry,
    NamedCarrierBypassEntry,
    StructuralBackend,
}

impl StructuralFamily {
    pub const COUNT_FAMILIES: [Self; 4] = [
        Self::DispatchOutcomeMatch,
        Self::IsaExitServiceImpl,
        Self::ServiceLoopEntry,
        Self::CarrierBypassEntry,
    ];

    pub const ALL: [Self; 11] = [
        Self::DispatchOutcomeMatch,
        Self::IsaExitServiceImpl,
        Self::ServiceLoopEntry,
        Self::CarrierBypassEntry,
        Self::SharedLoweringFile,
        Self::NonExecutorCrate,
        Self::ProbeBinaryFile,
        Self::TrackedRoot,
        Self::NamedServiceLoopEntry,
        Self::NamedCarrierBypassEntry,
        Self::StructuralBackend,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::DispatchOutcomeMatch => "dispatch_outcome_match",
            Self::IsaExitServiceImpl => "isa_exit_service_impl",
            Self::ServiceLoopEntry => "service_loop_entry",
            Self::CarrierBypassEntry => "carrier_bypass_entry",
            Self::SharedLoweringFile => "shared_lowering_file",
            Self::NonExecutorCrate => "non_executor_crate",
            Self::ProbeBinaryFile => "probe_binary_file",
            Self::TrackedRoot => "tracked_root",
            Self::NamedServiceLoopEntry => "named_service_loop_entry",
            Self::NamedCarrierBypassEntry => "named_carrier_bypass_entry",
            Self::StructuralBackend => "structural_backend",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == name)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleRule {
    pub prefix: String,
    pub backend: Backend,
    pub role: Role,
    pub kind: Kind,
    pub target_kind: TargetKind,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRule {
    pub path: String,
    pub backend: Backend,
    pub role: Role,
    pub kind: Kind,
    pub target_kind: TargetKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedServiceLoopRule {
    pub path: String,
    pub symbol: String,
    pub backend: Backend,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarrierBypassRule {
    pub path: String,
    pub symbol: String,
    pub kind: String,
    pub backend: Backend,
    #[serde(default)]
    pub cfg_target_arch: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema: u32,
    pub tracked_roots: Vec<String>,
    pub non_executor_crates: Vec<String>,
    pub shared_lowering_files: Vec<String>,
    #[serde(default)]
    pub probe_binary_files: Vec<String>,
    #[serde(default)]
    pub module_rules: Vec<ModuleRule>,
    #[serde(default)]
    pub file_rules: Vec<FileRule>,
    #[serde(default)]
    pub named_service_loop_entries: Vec<NamedServiceLoopRule>,
    #[serde(default)]
    pub carrier_bypass_entries: Vec<CarrierBypassRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Classification {
    pub backend: Backend,
    pub role: Role,
    pub kind: Kind,
    pub target_kind: TargetKind,
}

impl Policy {
    pub fn parse(text: &str) -> Result<Self, String> {
        let policy: Self = serde_json::from_str(text).map_err(|e| format!("{POLICY_PATH}: {e}"))?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn load(root: &Path) -> Result<Self, String> {
        let path = root.join(POLICY_PATH);
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text)
    }

    fn validate(&self) -> Result<(), String> {
        if self.schema != 1 {
            return Err(format!(
                "{POLICY_PATH}: unsupported schema {}; expected 1",
                self.schema
            ));
        }
        check_unique(&self.tracked_roots, "tracked_roots")?;
        check_unique(&self.non_executor_crates, "non_executor_crates")?;
        check_unique(&self.shared_lowering_files, "shared_lowering_files")?;
        check_unique(&self.probe_binary_files, "probe_binary_files")?;

        let mut prefixes = BTreeSet::new();
        for rule in &self.module_rules {
            if rule.prefix.is_empty() || rule.prefix.ends_with('/') {
                return Err(format!(
                    "{POLICY_PATH}: invalid module_rules prefix {:?}",
                    rule.prefix
                ));
            }
            if rule.backend == Backend::Unclassified {
                return Err(format!(
                    "{POLICY_PATH}: module_rules prefix {} may not use backend unclassified",
                    rule.prefix
                ));
            }
            if !prefixes.insert(rule.prefix.as_str()) {
                return Err(format!(
                    "{POLICY_PATH}: duplicate module_rules prefix {}",
                    rule.prefix
                ));
            }
        }

        let mut files = BTreeSet::new();
        for rule in &self.file_rules {
            if rule.path.is_empty() || !rule.path.ends_with(".rs") {
                return Err(format!(
                    "{POLICY_PATH}: invalid file_rules path {:?}",
                    rule.path
                ));
            }
            if rule.backend == Backend::Unclassified {
                return Err(format!(
                    "{POLICY_PATH}: file_rules path {} may not use backend unclassified",
                    rule.path
                ));
            }
            if !files.insert(rule.path.as_str()) {
                return Err(format!(
                    "{POLICY_PATH}: duplicate file_rules path {}",
                    rule.path
                ));
            }
        }

        let mut named_loops = BTreeSet::new();
        for rule in &self.named_service_loop_entries {
            if rule.path.is_empty() || rule.symbol.is_empty() {
                return Err(format!(
                    "{POLICY_PATH}: invalid named_service_loop_entries entry: {rule:?}"
                ));
            }
            if !named_loops.insert((rule.path.as_str(), rule.symbol.as_str())) {
                return Err(format!(
                    "{POLICY_PATH}: duplicate named_service_loop_entries entry {}::{}",
                    rule.path, rule.symbol
                ));
            }
        }

        let mut bypasses = BTreeSet::new();
        for rule in &self.carrier_bypass_entries {
            if rule.path.is_empty() || rule.symbol.is_empty() || rule.kind.is_empty() {
                return Err(format!(
                    "{POLICY_PATH}: invalid carrier_bypass_entries entry: {rule:?}"
                ));
            }
            if !bypasses.insert((rule.path.as_str(), rule.symbol.as_str())) {
                return Err(format!(
                    "{POLICY_PATH}: duplicate carrier_bypass_entries entry {}::{}",
                    rule.path, rule.symbol
                ));
            }
        }
        Ok(())
    }

    pub fn is_tracked(&self, rel_path: &str) -> bool {
        self.tracked_roots.iter().any(|root| {
            rel_path == root
                || rel_path
                    .strip_prefix(root.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    /// Explicit path and module classification: exact `file_rules` first, then
    /// longest directory-boundary match in `module_rules`. Zero heuristics.
    pub fn classify(&self, rel_path: &str) -> Option<Classification> {
        if let Some(rule) = self.file_rules.iter().find(|r| r.path == rel_path) {
            return Some(Classification {
                backend: rule.backend,
                role: rule.role,
                kind: rule.kind,
                target_kind: rule.target_kind,
            });
        }
        let mut best: Option<&ModuleRule> = None;
        for rule in &self.module_rules {
            let matches = rel_path == rule.prefix
                || rel_path
                    .strip_prefix(rule.prefix.as_str())
                    .is_some_and(|rest| rest.starts_with('/'));
            if matches && best.is_none_or(|prev| rule.prefix.len() > prev.prefix.len()) {
                best = Some(rule);
            }
        }
        best.map(|rule| Classification {
            backend: rule.backend,
            role: rule.role,
            kind: rule.kind,
            target_kind: rule.target_kind,
        })
    }

    fn exemption_items(&self) -> BTreeSet<(StructuralFamily, String)> {
        let mut items = BTreeSet::new();
        for path in &self.shared_lowering_files {
            items.insert((StructuralFamily::SharedLoweringFile, path.clone()));
        }
        for krate in &self.non_executor_crates {
            items.insert((StructuralFamily::NonExecutorCrate, krate.clone()));
        }
        for path in &self.probe_binary_files {
            items.insert((StructuralFamily::ProbeBinaryFile, path.clone()));
        }
        items
    }
}

fn check_unique(list: &[String], field: &str) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for item in list {
        if item.is_empty() {
            return Err(format!("{POLICY_PATH}: empty entry in {field}"));
        }
        if !seen.insert(item.as_str()) {
            return Err(format!(
                "{POLICY_PATH}: duplicate entry {item:?} in {field}"
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCensus {
    pub path: String,
    pub backend: Backend,
    pub role: Role,
    pub kind: Kind,
    pub target_kind: TargetKind,
    pub total_lines: u64,
    pub production_lines: u64,
    pub test_lines: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DispatchOutcomeMatchSite {
    pub file: String,
    pub backend: Backend,
    pub owner: String,
    pub construct: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IsaExitServiceEntry {
    pub file: String,
    pub backend: Backend,
    pub self_ty: String,
    pub production_lines: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ServiceLoopEntry {
    pub file: String,
    pub backend: Backend,
    pub symbol: String,
    pub detector: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CarrierBypassEntry {
    pub file: String,
    pub backend: Backend,
    pub symbol: String,
    pub kind: String,
    pub detector: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuralReport {
    pub dispatch_outcome_matches: Vec<DispatchOutcomeMatchSite>,
    pub isa_exit_service_impls: Vec<IsaExitServiceEntry>,
    pub service_loop_entries: Vec<ServiceLoopEntry>,
    pub carrier_bypass_entries: Vec<CarrierBypassEntry>,
    /// Per-(family, backend) counts used by the ratchet.
    pub counts_by_backend: BTreeMap<String, BTreeMap<String, u64>>,
    /// Total count per structural family.
    pub totals: BTreeMap<String, u64>,
    /// Sum of production lines across all `IsaExitService` impl blocks (trend only).
    pub isa_exit_service_total_lines: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CensusReport {
    pub schema: u32,
    pub total_production_lines: u64,
    pub backend_specific_production_lines: u64,
    pub shared_production_lines: u64,
    pub lines_by_backend: BTreeMap<String, u64>,
    pub lines_by_backend_and_role: BTreeMap<String, BTreeMap<String, u64>>,
    pub lines_by_backend_and_kind: BTreeMap<String, BTreeMap<String, u64>>,
    pub files: Vec<FileCensus>,
    pub structural: StructuralReport,
    #[serde(skip)]
    pub exemption_items: BTreeSet<(StructuralFamily, String)>,
    #[serde(skip)]
    policy_retreats: BTreeSet<(StructuralFamily, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMove {
    pub from_path: String,
    pub to_path: String,
    pub from_backend: Backend,
    pub to_backend: Backend,
    pub base_production_lines: u64,
    pub head_production_lines: u64,
    pub delta_lines: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaReport {
    pub base: String,
    pub total_production_lines_delta: i64,
    pub backend_specific_lines_delta: i64,
    pub shared_lines_delta: i64,
    pub lines_moved_to_shared: u64,
    pub deleted_files_count: usize,
    pub deleted_files_lines: u64,
    pub added_files_count: usize,
    pub added_files_lines: u64,
    pub moved_files: Vec<FileMove>,
    pub backend_deltas: BTreeMap<String, i64>,
    pub backend_role_deltas: BTreeMap<String, BTreeMap<String, i64>>,
    pub structural_deltas: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CombinedJsonReport {
    pub head: CensusReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta: Option<DeltaReport>,
}

fn rel_string(root: &Path, path: &Path) -> Result<String, String> {
    let rel = path
        .strip_prefix(root)
        .map_err(|e| format!("strip_prefix({}, {}): {e}", root.display(), path.display()))?;
    Ok(rel.to_string_lossy().replace('\\', "/"))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            collect_rs_files(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn attr_is_test_only(attr: &syn::Attribute) -> bool {
    if attr.path().is_ident("test") {
        return true;
    }
    if attr.path().is_ident("cfg")
        && let Ok(meta) = attr.parse_args::<syn::Meta>()
    {
        return absent_in_production(&meta);
    }
    false
}

fn attrs_test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(attr_is_test_only)
}

fn extract_path_attrs(attrs: &[syn::Attribute]) -> Vec<String> {
    let mut paths = Vec::new();
    for attr in attrs {
        if attr.path().is_ident("path")
            && let syn::Meta::NameValue(nv) = &attr.meta
            && let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
        {
            paths.push(s.value());
        } else if attr.path().is_ident("cfg_attr") {
            let _ = attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("path")
                    && let Ok(value) = meta.value()
                    && let Ok(lit) = value.parse::<syn::LitStr>()
                {
                    paths.push(lit.value());
                }
                Ok(())
            });
        }
    }
    paths
}

struct ModEdge {
    name: String,
    inline_stack: Vec<String>,
    explicit_paths: Vec<String>,
    test_only: bool,
}

struct ModEdgeCollector {
    inline_stack: Vec<String>,
    in_test: bool,
    edges: Vec<ModEdge>,
}

impl<'ast> Visit<'ast> for ModEdgeCollector {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let now_test = self.in_test || attrs_test_only(&node.attrs);
        if let Some((_, items)) = &node.content {
            let prev_test = self.in_test;
            self.in_test = now_test;
            self.inline_stack.push(node.ident.unraw().to_string());
            for item in items {
                self.visit_item(item);
            }
            self.inline_stack.pop();
            self.in_test = prev_test;
        } else {
            self.edges.push(ModEdge {
                name: node.ident.unraw().to_string(),
                inline_stack: self.inline_stack.clone(),
                explicit_paths: extract_path_attrs(&node.attrs),
                test_only: now_test,
            });
        }
    }
}

fn resolve_mod_candidates(parent_file: &Path, edge: &ModEdge) -> Vec<PathBuf> {
    let parent_dir = parent_file.parent().unwrap_or_else(|| Path::new("."));
    let stem = parent_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_mod_root = matches!(stem, "lib" | "main" | "mod");

    let mut bases = Vec::new();
    if is_mod_root {
        bases.push(parent_dir.to_path_buf());
    } else {
        bases.push(parent_dir.join(stem));
        bases.push(parent_dir.to_path_buf());
    }

    let mut candidates = Vec::new();
    for base in bases {
        let dir = edge
            .inline_stack
            .iter()
            .fold(base, |acc, seg| acc.join(seg));
        if edge.explicit_paths.is_empty() {
            candidates.push(dir.join(format!("{}.rs", edge.name)));
            candidates.push(dir.join(&edge.name).join("mod.rs"));
        } else {
            for explicit in &edge.explicit_paths {
                candidates.push(dir.join(explicit));
                candidates.push(parent_dir.join(explicit));
            }
        }
    }
    candidates
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

pub(crate) type ParsedCrateSources = (BTreeMap<String, (String, syn::File)>, BTreeSet<String>);

/// Discover every `.rs` file under `<crate>/src/` and prove which files are
/// test-only using only crate-level `#![cfg(test)]` and the module tree
/// (`#[cfg(test)] mod ...`). Unreachable files stay production (fail-closed).
pub(crate) fn discover_crate_src_files(
    root: &Path,
    crate_dir: &Path,
) -> Result<ParsedCrateSources, String> {
    let src_dir = crate_dir.join("src");
    if !src_dir.is_dir() {
        return Ok((BTreeMap::new(), BTreeSet::new()));
    }
    let mut rs_files = Vec::new();
    collect_rs_files(&src_dir, &mut rs_files)?;

    let mut sources = BTreeMap::new();
    for path in rs_files {
        let rel = rel_string(root, &path)?;
        let source = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        sources.insert(rel, source);
    }
    analyze_crate_src_map(sources)
}

/// Analyze an in-memory map of repo-relative `crates/<crate>/src/**/*.rs`
/// paths to their Rust source, proving which files are test-only via
/// `#![cfg(test)]` and the module tree (`#[cfg(test)] mod ...`).
pub(crate) fn analyze_crate_src_map(
    sources: BTreeMap<String, String>,
) -> Result<ParsedCrateSources, String> {
    let mut parsed = BTreeMap::new();
    let mut file_level_test = BTreeSet::new();
    for (rel, source) in sources {
        let ast = syn::parse_file(&source).map_err(|e| format!("{rel}: syn parse error: {e}"))?;
        if attrs_test_only(&ast.attrs) {
            file_level_test.insert(rel.clone());
        }
        parsed.insert(rel, (source, ast));
    }

    // Identify crate roots under src/: lib.rs, main.rs, bin/*.rs, bin/*/main.rs.
    let mut roots = Vec::new();
    for rel in parsed.keys() {
        let Some(after_src) = rel.split_once("/src/").map(|(_, tail)| tail) else {
            continue;
        };
        let is_root = after_src == "lib.rs"
            || after_src == "main.rs"
            || (after_src.starts_with("bin/")
                && (after_src.matches('/').count() == 1 || after_src.ends_with("/main.rs")));
        if is_root {
            roots.push(rel.clone());
        }
    }

    let mut reached_prod = BTreeSet::new();
    let mut reached_test = BTreeSet::new();
    let mut queue: Vec<(String, bool)> = Vec::new();
    for root_rel in roots {
        let is_test = file_level_test.contains(&root_rel);
        queue.push((root_rel, is_test));
    }

    let mut visited = BTreeSet::new();
    while let Some((rel, in_test)) = queue.pop() {
        if !visited.insert((rel.clone(), in_test)) {
            continue;
        }
        if in_test {
            reached_test.insert(rel.clone());
        } else {
            reached_prod.insert(rel.clone());
        }
        let Some((_, ast)) = parsed.get(&rel) else {
            continue;
        };
        let mut collector = ModEdgeCollector {
            inline_stack: Vec::new(),
            in_test,
            edges: Vec::new(),
        };
        collector.visit_file(ast);
        let full_parent = Path::new(&rel);
        for edge in collector.edges {
            for candidate in resolve_mod_candidates(full_parent, &edge) {
                let normalized = normalize_path(&candidate);
                let cand_rel = normalized.to_string_lossy().replace('\\', "/");
                if parsed.contains_key(&cand_rel) {
                    let child_test = edge.test_only || file_level_test.contains(&cand_rel);
                    queue.push((cand_rel, child_test));
                }
            }
        }
    }

    let mut proven_test_files = file_level_test;
    for rel in reached_test {
        if !reached_prod.contains(&rel) {
            proven_test_files.insert(rel);
        }
    }
    Ok((parsed, proven_test_files))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TestSpan {
    pub start: (usize, usize),
    pub end: (usize, usize),
}

fn mark_lines(bitmap: &mut [bool], start_line: usize, end_line: usize) {
    if start_line == 0 || end_line < start_line || bitmap.is_empty() {
        return;
    }
    let lo = start_line.saturating_sub(1).min(bitmap.len());
    let hi = end_line.min(bitmap.len());
    for slot in &mut bitmap[lo..hi] {
        *slot = true;
    }
}

fn span_line_range(attrs: &[syn::Attribute], node_span: proc_macro2::Span) -> (usize, usize) {
    let ts = span_col_range(attrs, node_span);
    (ts.start.0, ts.end.0)
}

fn span_col_range(attrs: &[syn::Attribute], node_span: proc_macro2::Span) -> TestSpan {
    let lc = |p: proc_macro2::LineColumn| (p.line, p.column);
    let mut start = lc(node_span.start());
    let mut end = lc(node_span.end());
    for attr in attrs {
        let sp = attr.span();
        start = start.min(lc(sp.start()));
        end = end.max(lc(sp.end()));
    }
    TestSpan { start, end }
}

struct TestSpanCollector {
    spans: Vec<TestSpan>,
}

impl TestSpanCollector {
    fn mark_if_test(&mut self, attrs: &[syn::Attribute], span: proc_macro2::Span) -> bool {
        if attrs_test_only(attrs) {
            self.spans.push(span_col_range(attrs, span));
            true
        } else {
            false
        }
    }
}

fn item_attrs(item: &syn::Item) -> &[syn::Attribute] {
    match item {
        syn::Item::Const(i) => &i.attrs,
        syn::Item::Enum(i) => &i.attrs,
        syn::Item::ExternCrate(i) => &i.attrs,
        syn::Item::Fn(i) => &i.attrs,
        syn::Item::ForeignMod(i) => &i.attrs,
        syn::Item::Impl(i) => &i.attrs,
        syn::Item::Macro(i) => &i.attrs,
        syn::Item::Mod(i) => &i.attrs,
        syn::Item::Static(i) => &i.attrs,
        syn::Item::Struct(i) => &i.attrs,
        syn::Item::Trait(i) => &i.attrs,
        syn::Item::TraitAlias(i) => &i.attrs,
        syn::Item::Type(i) => &i.attrs,
        syn::Item::Union(i) => &i.attrs,
        syn::Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn impl_item_attrs(item: &syn::ImplItem) -> &[syn::Attribute] {
    match item {
        syn::ImplItem::Const(i) => &i.attrs,
        syn::ImplItem::Fn(i) => &i.attrs,
        syn::ImplItem::Type(i) => &i.attrs,
        syn::ImplItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn trait_item_attrs(item: &syn::TraitItem) -> &[syn::Attribute] {
    match item {
        syn::TraitItem::Const(i) => &i.attrs,
        syn::TraitItem::Fn(i) => &i.attrs,
        syn::TraitItem::Type(i) => &i.attrs,
        syn::TraitItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn stmt_attrs(stmt: &syn::Stmt) -> &[syn::Attribute] {
    match stmt {
        syn::Stmt::Local(l) => &l.attrs,
        syn::Stmt::Item(i) => item_attrs(i),
        syn::Stmt::Expr(e, _) => expr_attrs(e),
        syn::Stmt::Macro(m) => &m.attrs,
    }
}

fn expr_attrs(expr: &syn::Expr) -> &[syn::Attribute] {
    match expr {
        syn::Expr::Array(e) => &e.attrs,
        syn::Expr::Assign(e) => &e.attrs,
        syn::Expr::Async(e) => &e.attrs,
        syn::Expr::Await(e) => &e.attrs,
        syn::Expr::Binary(e) => &e.attrs,
        syn::Expr::Block(e) => &e.attrs,
        syn::Expr::Break(e) => &e.attrs,
        syn::Expr::Call(e) => &e.attrs,
        syn::Expr::Cast(e) => &e.attrs,
        syn::Expr::Closure(e) => &e.attrs,
        syn::Expr::Const(e) => &e.attrs,
        syn::Expr::Continue(e) => &e.attrs,
        syn::Expr::Field(e) => &e.attrs,
        syn::Expr::ForLoop(e) => &e.attrs,
        syn::Expr::Group(e) => &e.attrs,
        syn::Expr::If(e) => &e.attrs,
        syn::Expr::Index(e) => &e.attrs,
        syn::Expr::Infer(e) => &e.attrs,
        syn::Expr::Let(e) => &e.attrs,
        syn::Expr::Lit(e) => &e.attrs,
        syn::Expr::Loop(e) => &e.attrs,
        syn::Expr::Macro(e) => &e.attrs,
        syn::Expr::Match(e) => &e.attrs,
        syn::Expr::MethodCall(e) => &e.attrs,
        syn::Expr::Paren(e) => &e.attrs,
        syn::Expr::Path(e) => &e.attrs,
        syn::Expr::Range(e) => &e.attrs,
        syn::Expr::RawAddr(e) => &e.attrs,
        syn::Expr::Reference(e) => &e.attrs,
        syn::Expr::Repeat(e) => &e.attrs,
        syn::Expr::Return(e) => &e.attrs,
        syn::Expr::Struct(e) => &e.attrs,
        syn::Expr::Try(e) => &e.attrs,
        syn::Expr::TryBlock(e) => &e.attrs,
        syn::Expr::Tuple(e) => &e.attrs,
        syn::Expr::Unary(e) => &e.attrs,
        syn::Expr::Unsafe(e) => &e.attrs,
        syn::Expr::While(e) => &e.attrs,
        syn::Expr::Yield(e) => &e.attrs,
        _ => &[],
    }
}

impl<'ast> Visit<'ast> for TestSpanCollector {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        if !self.mark_if_test(item_attrs(node), node.span()) {
            visit::visit_item(self, node);
        }
    }

    fn visit_impl_item(&mut self, node: &'ast syn::ImplItem) {
        if !self.mark_if_test(impl_item_attrs(node), node.span()) {
            visit::visit_impl_item(self, node);
        }
    }

    fn visit_trait_item(&mut self, node: &'ast syn::TraitItem) {
        if !self.mark_if_test(trait_item_attrs(node), node.span()) {
            visit::visit_trait_item(self, node);
        }
    }

    fn visit_field(&mut self, node: &'ast syn::Field) {
        if !self.mark_if_test(&node.attrs, node.span()) {
            visit::visit_field(self, node);
        }
    }

    fn visit_variant(&mut self, node: &'ast syn::Variant) {
        if !self.mark_if_test(&node.attrs, node.span()) {
            visit::visit_variant(self, node);
        }
    }

    fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
        if !self.mark_if_test(stmt_attrs(node), node.span()) {
            visit::visit_stmt(self, node);
        }
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        if !self.mark_if_test(&node.attrs, node.span()) {
            visit::visit_arm(self, node);
        }
    }
}

pub(crate) fn collect_test_spans(ast: &syn::File) -> Vec<TestSpan> {
    let mut collector = TestSpanCollector { spans: Vec::new() };
    collector.visit_file(ast);
    collector.spans
}

pub(crate) fn compute_test_line_bitmap(source: &str, ast: &syn::File) -> Vec<bool> {
    let total = source.lines().count();
    let mut bitmap = vec![false; total];
    if attrs_test_only(&ast.attrs) {
        bitmap.fill(true);
        return bitmap;
    }
    for span in collect_test_spans(ast) {
        mark_lines(&mut bitmap, span.start.0, span.end.0);
    }
    bitmap
}

fn collect_use_aliases(ast: &syn::File) -> FileAliases {
    let mut aliases = FileAliases::default();
    aliases
        .dispatch_outcome
        .insert("DispatchOutcome".to_owned());
    aliases.isa_exit_service.insert("IsaExitService".to_owned());
    aliases
        .persistent_executor
        .insert("PersistentExecutor".to_owned());

    struct AliasVisitor<'a>(&'a mut FileAliases);
    impl<'ast> Visit<'ast> for AliasVisitor<'_> {
        fn visit_item(&mut self, node: &'ast syn::Item) {
            if attrs_test_only(item_attrs(node)) {
                return;
            }
            visit::visit_item(self, node);
        }

        fn visit_use_tree(&mut self, node: &'ast syn::UseTree) {
            if let syn::UseTree::Rename(rename) = node {
                let original = rename.ident.unraw().to_string();
                let alias = rename.rename.unraw().to_string();
                if alias != "_" {
                    if original == "DispatchOutcome" {
                        self.0.dispatch_outcome.insert(alias.clone());
                    } else if original == "IsaExitService" {
                        self.0.isa_exit_service.insert(alias.clone());
                    } else if original == "PersistentExecutor" {
                        self.0.persistent_executor.insert(alias);
                    }
                }
            }
            visit::visit_use_tree(self, node);
        }
    }

    AliasVisitor(&mut aliases).visit_file(ast);
    aliases
}

#[derive(Default)]
struct FileAliases {
    dispatch_outcome: BTreeSet<String>,
    isa_exit_service: BTreeSet<String>,
    persistent_executor: BTreeSet<String>,
}

fn path_matches_enum_variant(path: &syn::Path, type_names: &BTreeSet<String>) -> bool {
    let segs: Vec<String> = path
        .segments
        .iter()
        .map(|s| s.ident.unraw().to_string())
        .collect();
    if segs.len() < 2 {
        return false;
    }
    // Check if second-to-last segment names DispatchOutcome (or an alias).
    let type_seg = &segs[segs.len() - 2];
    type_names.contains(type_seg)
}

fn pat_matches_dispatch_outcome(pat: &syn::Pat, names: &BTreeSet<String>) -> bool {
    match pat {
        syn::Pat::Path(p) => path_matches_enum_variant(&p.path, names),
        syn::Pat::Struct(p) => path_matches_enum_variant(&p.path, names),
        syn::Pat::TupleStruct(p) => path_matches_enum_variant(&p.path, names),
        syn::Pat::Or(p) => p
            .cases
            .iter()
            .any(|case| pat_matches_dispatch_outcome(case, names)),
        syn::Pat::Ident(p) => p
            .subpat
            .as_ref()
            .is_some_and(|(_, sub)| pat_matches_dispatch_outcome(sub, names)),
        syn::Pat::Paren(p) => pat_matches_dispatch_outcome(&p.pat, names),
        syn::Pat::Reference(p) => pat_matches_dispatch_outcome(&p.pat, names),
        syn::Pat::Slice(p) => p
            .elems
            .iter()
            .any(|e| pat_matches_dispatch_outcome(e, names)),
        syn::Pat::Tuple(p) => p
            .elems
            .iter()
            .any(|e| pat_matches_dispatch_outcome(e, names)),
        syn::Pat::Type(p) => pat_matches_dispatch_outcome(&p.pat, names),
        _ => false,
    }
}

fn tokens_match_dispatch_outcome(stream: TokenStream, names: &BTreeSet<String>) -> bool {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let mut i = 0;
    while i < tokens.len() {
        match &tokens[i] {
            TokenTree::Ident(ident) if names.contains(&ident.unraw().to_string()) => {
                if matches!(tokens.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == ':')
                    && matches!(tokens.get(i + 2), Some(TokenTree::Punct(p)) if p.as_char() == ':')
                    && matches!(tokens.get(i + 3), Some(TokenTree::Ident(_)))
                {
                    return true;
                }
            }
            TokenTree::Group(group) if tokens_match_dispatch_outcome(group.stream(), names) => {
                return true;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn compact_type_name(ty: &syn::Type) -> String {
    ty.to_token_stream()
        .to_string()
        .replace(" < ", "<")
        .replace(" >", ">")
        .replace(" , ", ", ")
        .replace(" :: ", "::")
}

fn self_ty_base_ident(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.unraw().to_string()),
        _ => None,
    }
}

fn extract_cfg_target_arch(attrs: &[syn::Attribute]) -> Option<String> {
    fn walk_meta(meta: &syn::Meta) -> Option<String> {
        match meta {
            syn::Meta::NameValue(nv) if nv.path.is_ident("target_arch") => {
                if let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) = &nv.value
                {
                    return Some(s.value());
                }
                None
            }
            syn::Meta::List(list) if list.path.is_ident("all") || list.path.is_ident("any") => {
                let items = list
                    .parse_args_with(
                        syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                    )
                    .ok()?;
                items.iter().find_map(walk_meta)
            }
            _ => None,
        }
    }
    for attr in attrs {
        if attr.path().is_ident("cfg")
            && let Ok(meta) = attr.parse_args::<syn::Meta>()
            && let Some(arch) = walk_meta(&meta)
        {
            return Some(arch);
        }
    }
    None
}

/// Returns true if a `fn main()` body is more than an unsupported-host stub
/// (a stub only prints a message / calls `exit`).
fn main_body_is_live_runner(block: &syn::Block) -> bool {
    struct LiveCallFinder(bool);
    impl<'ast> Visit<'ast> for LiveCallFinder {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(p) = &*node.func {
                let last = p
                    .path
                    .segments
                    .last()
                    .map(|s| s.ident.unraw().to_string())
                    .unwrap_or_default();
                if last != "exit" && last != "args" {
                    self.0 = true;
                }
            }
            visit::visit_expr_call(self, node);
        }

        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            let name = node.method.unraw().to_string();
            if !matches!(name.as_str(), "skip" | "next" | "as_deref") {
                self.0 = true;
            }
            visit::visit_expr_method_call(self, node);
        }
    }
    let mut finder = LiveCallFinder(false);
    finder.visit_block(block);
    finder.0
}

const BYPASS_CALL_TARGETS: &[&str] = &[
    "run_elf_service_loop",
    "run_elf_kvm",
    "run_elf_kvm_x86",
    "run_elf_bhyve",
    "run_elf_nvmm",
    "run_single_process",
    "run_single_process_with_executor",
    "run_single_process_with_executor_and_setup",
    "run_single_process_inner",
    "run_syscall_loop",
    "run_syscall_loop_with_dispatcher",
    "run_combined_syscall_loop",
    "run_combined_syscall_loop_with_dispatcher",
    "run_split_loop",
    "run_threaded_loop",
    "run_threaded_hvf_loop",
    "run_address_space_with_hvf_and_dispatcher",
    "run_static_elf_with_hvf_and_dispatcher",
    "run_static_elf_with_hvf_args_and_dispatcher",
    "run_static_elf_with_hvf_args_and_dispatcher_debug",
    "run_static_elf_with_backend_args_and_dispatcher_debug",
    "run_static_elf_bytes_with_hvf_args_and_dispatcher",
    "run_rootfs_elf_with_hvf_args_and_dispatcher",
    "run_rootfs_elf_with_hvf_args_and_dispatcher_debug",
    "run_rootfs_elf_with_hvf_args_debug",
    "run_rootfs_elf_with_hvf_args_and_dispatcher_debug_on",
    "run_elf_from_dispatcher_debug_on",
    "run_static_hvpatch",
];

const BYPASS_TYPE_TARGETS: &[&str] = &["HvpatchPersistentExecutorFactory", "SoftRootLane"];

fn block_calls_next_syscall(block: &syn::Block) -> bool {
    struct Finder(bool);
    impl<'ast> Visit<'ast> for Finder {
        fn visit_item(&mut self, node: &'ast syn::Item) {
            // Do not attribute nested helper fn bodies to the outer fn.
            if !matches!(node, syn::Item::Fn(_) | syn::Item::Impl(_))
                && !attrs_test_only(item_attrs(node))
            {
                visit::visit_item(self, node);
            }
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if node.method.unraw() == "next_syscall" {
                self.0 = true;
            }
            visit::visit_expr_method_call(self, node);
        }
    }
    let mut finder = Finder(false);
    finder.visit_block(block);
    finder.0
}

fn block_invokes_bypass(block: &syn::Block) -> bool {
    struct Finder(bool);
    impl<'ast> Visit<'ast> for Finder {
        fn visit_item(&mut self, node: &'ast syn::Item) {
            if !attrs_test_only(item_attrs(node)) {
                visit::visit_item(self, node);
            }
        }
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(p) = &*node.func
                && let Some(last) = p.path.segments.last()
            {
                let name = last.ident.unraw().to_string();
                if BYPASS_CALL_TARGETS.contains(&name.as_str()) {
                    self.0 = true;
                }
            }
            visit::visit_expr_call(self, node);
        }
        fn visit_path(&mut self, node: &'ast syn::Path) {
            for seg in &node.segments {
                let name = seg.ident.unraw().to_string();
                if BYPASS_TYPE_TARGETS.contains(&name.as_str()) {
                    self.0 = true;
                }
            }
            visit::visit_path(self, node);
        }
    }
    let mut finder = Finder(false);
    finder.visit_block(block);
    finder.0
}

/// AST liveness is independent of whether the current policy counts the file.
#[derive(Default)]
struct LiveSymbols {
    functions: BTreeSet<String>,
    public_functions: BTreeSet<String>,
    main_arches: BTreeSet<String>,
}

struct FileSymbols {
    live: LiveSymbols,
    is_executor: bool,
    counts_main: bool,
}

struct StructuralScanner<'a> {
    rel_path: &'a str,
    backend: Backend,
    is_shared_lowering: bool,
    is_probe_binary: bool,
    is_tracked_root: bool,
    aliases: &'a FileAliases,
    is_test_line: &'a [bool],
    current_impl_ty: Option<String>,
    current_fn: Option<String>,
    in_syscall_trap_impl: bool,
    in_isa_exit_service_impl: bool,

    // Discovered production symbols for verifying policy entries.
    live: LiveSymbols,

    dispatch_matches: Vec<DispatchOutcomeMatchSite>,
    isa_exit_impls: Vec<IsaExitServiceEntry>,
    service_loops: Vec<ServiceLoopEntry>,
    carrier_bypasses: Vec<CarrierBypassEntry>,
}

impl<'a> StructuralScanner<'a> {
    fn owner_label(&self) -> String {
        match (&self.current_impl_ty, &self.current_fn) {
            (Some(ty), Some(func)) => format!("{ty}::{func}"),
            (None, Some(func)) => func.clone(),
            (Some(ty), None) => ty.clone(),
            (None, None) => "<module>".to_owned(),
        }
    }

    fn counts_standalone_main(&self) -> bool {
        self.is_tracked_root && !self.is_probe_binary && self.backend.is_backend_specific()
    }

    fn backend_for_main(&self, cfg_arch: Option<&str>) -> Backend {
        if self.rel_path == "crates/carrick-vmm-kvm/src/main.rs" {
            match cfg_arch {
                Some("aarch64") => return Backend::KvmArm,
                Some("x86_64") => return Backend::KvmX86,
                _ => {}
            }
        }
        self.backend
    }
}

impl<'ast> Visit<'ast> for StructuralScanner<'_> {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        if attrs_test_only(item_attrs(node)) {
            return;
        }
        visit::visit_item(self, node);
    }

    fn visit_impl_item(&mut self, node: &'ast syn::ImplItem) {
        if attrs_test_only(impl_item_attrs(node)) {
            return;
        }
        visit::visit_impl_item(self, node);
    }

    fn visit_trait_item(&mut self, node: &'ast syn::TraitItem) {
        if attrs_test_only(trait_item_attrs(node)) {
            return;
        }
        visit::visit_trait_item(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
        if attrs_test_only(stmt_attrs(node)) {
            return;
        }
        visit::visit_stmt(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let self_ty = compact_type_name(&node.self_ty);
        let trait_last = node
            .trait_
            .as_ref()
            .and_then(|(_, path, _)| path.segments.last())
            .map(|s| s.ident.unraw().to_string());

        let is_isa_exit = trait_last
            .as_deref()
            .is_some_and(|t| self.aliases.isa_exit_service.contains(t));
        let is_persistent_exec = trait_last
            .as_deref()
            .is_some_and(|t| self.aliases.persistent_executor.contains(t));
        let is_syscall_trap = trait_last.as_deref() == Some("SyscallTrap");

        if is_isa_exit {
            let (s, e) = span_line_range(&node.attrs, node.span());
            let mut prod_lines = 0u64;
            if s > 0 && e >= s {
                let lo = s.saturating_sub(1).min(self.is_test_line.len());
                let hi = e.min(self.is_test_line.len());
                for &test_line in &self.is_test_line[lo..hi] {
                    if !test_line {
                        prod_lines += 1;
                    }
                }
            }
            self.isa_exit_impls.push(IsaExitServiceEntry {
                file: self.rel_path.to_owned(),
                backend: self.backend,
                self_ty: self_ty.clone(),
                production_lines: prod_lines,
            });
        }

        if is_persistent_exec
            && self_ty_base_ident(&node.self_ty).as_deref() != Some("CarrierExecutor")
        {
            self.service_loops.push(ServiceLoopEntry {
                file: self.rel_path.to_owned(),
                backend: self.backend,
                symbol: format!("impl PersistentExecutor for {self_ty}"),
                detector: "persistent_executor_impl".to_owned(),
            });
        }

        let prev_ty = self.current_impl_ty.replace(self_ty);
        let prev_trap = self.in_syscall_trap_impl;
        let prev_isa = self.in_isa_exit_service_impl;
        self.in_syscall_trap_impl = is_syscall_trap;
        self.in_isa_exit_service_impl = is_isa_exit;

        visit::visit_item_impl(self, node);

        self.in_isa_exit_service_impl = prev_isa;
        self.in_syscall_trap_impl = prev_trap;
        self.current_impl_ty = prev_ty;
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let name = node.sig.ident.unraw().to_string();
        self.live.functions.insert(name.clone());
        let is_pub = matches!(node.vis, syn::Visibility::Public(_));
        if is_pub {
            self.live.public_functions.insert(name.clone());
        }

        if name == "main" && main_body_is_live_runner(&node.block) {
            let cfg_arch = extract_cfg_target_arch(&node.attrs);
            let arch_tag = cfg_arch.as_deref().unwrap_or("default").to_owned();
            self.live.main_arches.insert(arch_tag.clone());
            if self.counts_standalone_main() {
                self.carrier_bypasses.push(CarrierBypassEntry {
                    file: self.rel_path.to_owned(),
                    backend: self.backend_for_main(cfg_arch.as_deref()),
                    symbol: format!("main[{arch_tag}]"),
                    kind: "standalone_binary".to_owned(),
                    detector: "standalone_bin_main".to_owned(),
                });
            }
        }

        if is_pub
            && self.is_tracked_root
            && !self.is_probe_binary
            && block_invokes_bypass(&node.block)
        {
            self.carrier_bypasses.push(CarrierBypassEntry {
                file: self.rel_path.to_owned(),
                backend: self.backend,
                symbol: name.clone(),
                kind: "public_api".to_owned(),
                detector: "bypass_api_call".to_owned(),
            });
        }

        let prev_fn = self.current_fn.replace(name.clone());
        if !self.in_syscall_trap_impl && block_calls_next_syscall(&node.block) {
            self.service_loops.push(ServiceLoopEntry {
                file: self.rel_path.to_owned(),
                backend: self.backend,
                symbol: self.owner_label(),
                detector: "next_syscall_loop".to_owned(),
            });
        }
        visit::visit_item_fn(self, node);
        self.current_fn = prev_fn;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let name = node.sig.ident.unraw().to_string();
        if let Some(ty) = &self.current_impl_ty {
            self.live.functions.insert(format!("{ty}::{name}"));
            if matches!(node.vis, syn::Visibility::Public(_)) {
                self.live.public_functions.insert(format!("{ty}::{name}"));
            }
        }
        let prev_fn = self.current_fn.replace(name.clone());
        // `service_stop` is the one stop entry (#4070); the two per-seat
        // names it replaced still count, so restoring either is a new entry.
        if self.in_isa_exit_service_impl
            && matches!(
                name.as_str(),
                "service_stop" | "service_loaded_stop" | "service_idle_stop"
            )
        {
            self.service_loops.push(ServiceLoopEntry {
                file: self.rel_path.to_owned(),
                backend: self.backend,
                symbol: self.owner_label(),
                detector: "isa_exit_service_entry".to_owned(),
            });
        }
        if !self.in_syscall_trap_impl && block_calls_next_syscall(&node.block) {
            self.service_loops.push(ServiceLoopEntry {
                file: self.rel_path.to_owned(),
                backend: self.backend,
                symbol: self.owner_label(),
                detector: "next_syscall_loop".to_owned(),
            });
        }
        visit::visit_impl_item_fn(self, node);
        self.current_fn = prev_fn;
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        if !self.is_shared_lowering
            && node.arms.iter().any(|arm| {
                !attrs_test_only(&arm.attrs)
                    && pat_matches_dispatch_outcome(&arm.pat, &self.aliases.dispatch_outcome)
            })
        {
            self.dispatch_matches.push(DispatchOutcomeMatchSite {
                file: self.rel_path.to_owned(),
                backend: self.backend,
                owner: self.owner_label(),
                construct: "match".to_owned(),
            });
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
        if !self.is_shared_lowering
            && pat_matches_dispatch_outcome(&node.pat, &self.aliases.dispatch_outcome)
        {
            self.dispatch_matches.push(DispatchOutcomeMatchSite {
                file: self.rel_path.to_owned(),
                backend: self.backend,
                owner: self.owner_label(),
                construct: "if_or_while_let".to_owned(),
            });
        }
        visit::visit_expr_let(self, node);
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if !self.is_shared_lowering
            && node.init.as_ref().is_some_and(|i| i.diverge.is_some())
            && pat_matches_dispatch_outcome(&node.pat, &self.aliases.dispatch_outcome)
        {
            self.dispatch_matches.push(DispatchOutcomeMatchSite {
                file: self.rel_path.to_owned(),
                backend: self.backend,
                owner: self.owner_label(),
                construct: "let_else".to_owned(),
            });
        }
        visit::visit_local(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if !self.is_shared_lowering
            && node
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident.unraw() == "matches")
            && tokens_match_dispatch_outcome(node.tokens.clone(), &self.aliases.dispatch_outcome)
        {
            self.dispatch_matches.push(DispatchOutcomeMatchSite {
                file: self.rel_path.to_owned(),
                backend: self.backend,
                owner: self.owner_label(),
                construct: "matches_macro".to_owned(),
            });
        }
        visit::visit_macro(self, node);
    }
}

/// Run the full executor census on `root` using `policy`.
fn scan(
    root: &Path,
    policy: &Policy,
    baseline: Option<(&Policy, &CensusReport)>,
) -> Result<CensusReport, String> {
    let crates_dir = root.join("crates");
    if !crates_dir.is_dir() {
        return Err(format!(
            "executor-census: missing crates/ directory under {}",
            root.display()
        ));
    }

    let non_executor: BTreeSet<&str> = policy
        .non_executor_crates
        .iter()
        .map(String::as_str)
        .collect();
    let shared_lowering: BTreeSet<&str> = policy
        .shared_lowering_files
        .iter()
        .map(String::as_str)
        .collect();
    let probe_binaries: BTreeSet<&str> = policy
        .probe_binary_files
        .iter()
        .map(String::as_str)
        .collect();

    let mut crate_dirs: Vec<PathBuf> = fs::read_dir(&crates_dir)
        .map_err(|e| format!("{}: {e}", crates_dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", crates_dir.display()))?
        .into_iter()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect();
    crate_dirs.sort();

    let mut policy_retreats = BTreeSet::new();
    let mut removed_loops = Vec::new();
    let mut removed_bypasses = Vec::new();
    let mut base_structural_files = BTreeSet::new();
    if let Some((base_policy, base)) = baseline {
        for root_path in &base_policy.tracked_roots {
            if !policy.is_tracked(root_path) && root.join(root_path).is_dir() {
                policy_retreats.insert((StructuralFamily::TrackedRoot, root_path.clone()));
            }
        }
        removed_loops.extend(
            base_policy
                .named_service_loop_entries
                .iter()
                .filter(|rule| !policy.named_service_loop_entries.contains(rule)),
        );
        removed_bypasses.extend(
            base_policy
                .carrier_bypass_entries
                .iter()
                .filter(|rule| !policy.carrier_bypass_entries.contains(rule)),
        );

        let sites = &base.structural;
        base_structural_files.extend(
            sites
                .dispatch_outcome_matches
                .iter()
                .map(|site| site.file.as_str())
                .chain(
                    sites
                        .isa_exit_service_impls
                        .iter()
                        .map(|site| site.file.as_str()),
                )
                .chain(
                    sites
                        .service_loop_entries
                        .iter()
                        .map(|site| site.file.as_str()),
                )
                .chain(
                    sites
                        .carrier_bypass_entries
                        .iter()
                        .map(|site| site.file.as_str()),
                ),
        );
    }
    let removed_paths: BTreeSet<&str> = removed_loops
        .iter()
        .map(|rule| rule.path.as_str())
        .chain(removed_bypasses.iter().map(|rule| rule.path.as_str()))
        .collect();

    let mut unclassified_tracked = Vec::new();
    let mut files = Vec::new();
    let mut dispatch_matches = Vec::new();
    let mut isa_exit_impls = Vec::new();
    let mut service_loops = Vec::new();
    let mut carrier_bypasses = Vec::new();

    // Live production symbols per file for verifying policy-declared entries.
    let mut symbols_by_file = BTreeMap::new();

    for crate_dir in crate_dirs {
        let crate_name = crate_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned();
        let is_non_executor = non_executor.contains(crate_name.as_str());
        let crate_prefix = format!("crates/{crate_name}/");
        let crate_has_tracked_root = policy
            .tracked_roots
            .iter()
            .any(|root| root == &format!("crates/{crate_name}") || root.starts_with(&crate_prefix));
        let crate_has_removed_entries = removed_paths
            .iter()
            .any(|path| path.starts_with(&crate_prefix));
        if is_non_executor && !crate_has_tracked_root && !crate_has_removed_entries {
            continue;
        }
        let (parsed_files, proven_test_files) = discover_crate_src_files(root, &crate_dir)?;

        for (rel_path, (source, ast)) in parsed_files {
            if proven_test_files.contains(&rel_path) {
                continue;
            }
            let tracked = policy.is_tracked(&rel_path);
            let classification = policy.classify(&rel_path);
            if tracked && classification.is_none() {
                unclassified_tracked.push(rel_path.clone());
                continue;
            }

            let is_test_line = compute_test_line_bitmap(&source, &ast);
            let total_lines = is_test_line.len() as u64;
            let test_lines = is_test_line.iter().filter(|&&t| t).count() as u64;
            let production_lines = total_lines.saturating_sub(test_lines);

            if let Some(class) = classification
                && tracked
            {
                files.push(FileCensus {
                    path: rel_path.clone(),
                    backend: class.backend,
                    role: class.role,
                    kind: class.kind,
                    target_kind: class.target_kind,
                    total_lines,
                    production_lines,
                    test_lines,
                });
            }

            if is_non_executor && !removed_paths.contains(rel_path.as_str()) {
                continue;
            }

            let backend = classification.map_or(Backend::Unclassified, |c| c.backend);
            let aliases = collect_use_aliases(&ast);
            let mut scanner = StructuralScanner {
                rel_path: &rel_path,
                backend,
                is_shared_lowering: shared_lowering.contains(rel_path.as_str()),
                is_probe_binary: probe_binaries.contains(rel_path.as_str()),
                is_tracked_root: tracked,
                aliases: &aliases,
                is_test_line: &is_test_line,
                current_impl_ty: None,
                current_fn: None,
                in_syscall_trap_impl: false,
                in_isa_exit_service_impl: false,
                live: LiveSymbols::default(),
                dispatch_matches: Vec::new(),
                isa_exit_impls: Vec::new(),
                service_loops: Vec::new(),
                carrier_bypasses: Vec::new(),
            };
            scanner.visit_file(&ast);

            // Changing the policy backend of a file with surviving structural
            // sites can transfer debt without retiring the sites. Main liveness
            // is collected before policy filters such as the shared backend.
            if let Some((base, _)) = baseline
                && !is_non_executor
                && base_structural_files.contains(rel_path.as_str())
            {
                let old_backend = base
                    .classify(&rel_path)
                    .map_or(Backend::Unclassified, |c| c.backend);
                if old_backend != backend
                    && (!scanner.dispatch_matches.is_empty()
                        || !scanner.isa_exit_impls.is_empty()
                        || !scanner.service_loops.is_empty()
                        || !scanner.carrier_bypasses.is_empty()
                        || (old_backend.is_backend_specific()
                            && base.is_tracked(&rel_path)
                            && !base.probe_binary_files.contains(&rel_path)
                            && !scanner.live.main_arches.is_empty()))
                {
                    policy_retreats.insert((StructuralFamily::StructuralBackend, rel_path.clone()));
                }
            }

            let counts_main = scanner.counts_standalone_main();
            symbols_by_file.insert(
                rel_path.clone(),
                FileSymbols {
                    live: scanner.live,
                    is_executor: !is_non_executor,
                    counts_main,
                },
            );
            if is_non_executor {
                continue;
            }

            dispatch_matches.extend(scanner.dispatch_matches);
            isa_exit_impls.extend(scanner.isa_exit_impls);
            service_loops.extend(scanner.service_loops);
            carrier_bypasses.extend(scanner.carrier_bypasses);
        }
    }

    if !unclassified_tracked.is_empty() {
        return Err(format!(
            "executor-census: unclassified production file(s) in tracked roots (add explicit rules to {POLICY_PATH}):\n  {}",
            unclassified_tracked.join("\n  ")
        ));
    }

    // Verify and merge policy-declared named service-loop entries.
    let mut stale_entries = Vec::new();
    let mut existing_loop_keys: BTreeSet<(String, String)> = service_loops
        .iter()
        .map(|e| (e.file.clone(), e.symbol.clone()))
        .collect();
    for (rule, removed) in policy
        .named_service_loop_entries
        .iter()
        .map(|rule| (rule, false))
        .chain(removed_loops.into_iter().map(|rule| (rule, true)))
    {
        let symbols = symbols_by_file.get(&rule.path);
        let is_live = symbols.is_some_and(|s| s.live.functions.contains(&rule.symbol));
        if removed {
            if is_live {
                policy_retreats.insert((
                    StructuralFamily::NamedServiceLoopEntry,
                    format!("{}::{}", rule.path, rule.symbol),
                ));
            }
            continue;
        }
        if !is_live || !symbols.is_some_and(|s| s.is_executor) {
            stale_entries.push(format!(
                "stale named_service_loop_entries item: {}::{}",
                rule.path, rule.symbol
            ));
            continue;
        }
        if existing_loop_keys.insert((rule.path.clone(), rule.symbol.clone())) {
            service_loops.push(ServiceLoopEntry {
                file: rule.path.clone(),
                backend: rule.backend,
                symbol: rule.symbol.clone(),
                detector: "policy_named".to_owned(),
            });
        }
    }

    // Verify and merge policy-declared carrier-bypass entries.
    let mut existing_bypass_keys: BTreeSet<(String, String)> = carrier_bypasses
        .iter()
        .map(|e| (e.file.clone(), e.symbol.clone()))
        .collect();
    for (rule, removed) in policy
        .carrier_bypass_entries
        .iter()
        .map(|rule| (rule, false))
        .chain(removed_bypasses.into_iter().map(|rule| (rule, true)))
    {
        let symbols = symbols_by_file.get(&rule.path);
        let is_binary = rule.kind == "standalone_binary";
        let is_live = symbols.is_some_and(|s| {
            if is_binary {
                let arch = rule.cfg_target_arch.as_deref().unwrap_or("default");
                s.live.main_arches.contains(arch)
            } else {
                s.live.public_functions.contains(&rule.symbol)
            }
        });
        if removed {
            if is_live {
                policy_retreats.insert((
                    StructuralFamily::NamedCarrierBypassEntry,
                    format!("{}::{}", rule.path, rule.symbol),
                ));
            }
            continue;
        }
        if !is_live || !symbols.is_some_and(|s| s.is_executor && (!is_binary || s.counts_main)) {
            stale_entries.push(format!(
                "stale carrier_bypass_entries item: {}::{} ({})",
                rule.path, rule.symbol, rule.kind
            ));
            continue;
        }
        if existing_bypass_keys.insert((rule.path.clone(), rule.symbol.clone())) {
            carrier_bypasses.push(CarrierBypassEntry {
                file: rule.path.clone(),
                backend: rule.backend,
                symbol: rule.symbol.clone(),
                kind: rule.kind.clone(),
                detector: "policy_named".to_owned(),
            });
        }
    }

    if !stale_entries.is_empty() {
        return Err(format!(
            "executor-census: stale entries in {POLICY_PATH} (retire them with the deleted code):\n  {}",
            stale_entries.join("\n  ")
        ));
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));
    dispatch_matches.sort();
    isa_exit_impls.sort();
    service_loops.sort();
    carrier_bypasses.sort();

    // Aggregate line counts.
    let mut total_production_lines = 0u64;
    let mut backend_specific_production_lines = 0u64;
    let mut shared_production_lines = 0u64;
    let mut lines_by_backend: BTreeMap<String, u64> = BTreeMap::new();
    let mut lines_by_backend_and_role: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut lines_by_backend_and_kind: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();

    for f in &files {
        total_production_lines += f.production_lines;
        if f.backend.is_backend_specific() {
            backend_specific_production_lines += f.production_lines;
        } else {
            shared_production_lines += f.production_lines;
        }
        let b_key = f.backend.as_str().to_owned();
        *lines_by_backend.entry(b_key.clone()).or_default() += f.production_lines;
        *lines_by_backend_and_role
            .entry(b_key.clone())
            .or_default()
            .entry(f.role.as_str().to_owned())
            .or_default() += f.production_lines;
        *lines_by_backend_and_kind
            .entry(b_key)
            .or_default()
            .entry(f.kind.as_str().to_owned())
            .or_default() += f.production_lines;
    }

    // Aggregate structural counts per (family, backend).
    let mut counts_by_backend: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    for fam in StructuralFamily::COUNT_FAMILIES {
        counts_by_backend.insert(fam.as_str().to_owned(), BTreeMap::new());
    }
    for m in &dispatch_matches {
        *counts_by_backend
            .entry(StructuralFamily::DispatchOutcomeMatch.as_str().to_owned())
            .or_default()
            .entry(m.backend.as_str().to_owned())
            .or_default() += 1;
    }
    for imp in &isa_exit_impls {
        *counts_by_backend
            .entry(StructuralFamily::IsaExitServiceImpl.as_str().to_owned())
            .or_default()
            .entry(imp.backend.as_str().to_owned())
            .or_default() += 1;
    }
    for entry in &service_loops {
        *counts_by_backend
            .entry(StructuralFamily::ServiceLoopEntry.as_str().to_owned())
            .or_default()
            .entry(entry.backend.as_str().to_owned())
            .or_default() += 1;
    }
    for entry in &carrier_bypasses {
        *counts_by_backend
            .entry(StructuralFamily::CarrierBypassEntry.as_str().to_owned())
            .or_default()
            .entry(entry.backend.as_str().to_owned())
            .or_default() += 1;
    }

    let mut totals = BTreeMap::new();
    totals.insert(
        StructuralFamily::DispatchOutcomeMatch.as_str().to_owned(),
        dispatch_matches.len() as u64,
    );
    totals.insert(
        StructuralFamily::IsaExitServiceImpl.as_str().to_owned(),
        isa_exit_impls.len() as u64,
    );
    totals.insert(
        StructuralFamily::ServiceLoopEntry.as_str().to_owned(),
        service_loops.len() as u64,
    );
    totals.insert(
        StructuralFamily::CarrierBypassEntry.as_str().to_owned(),
        carrier_bypasses.len() as u64,
    );

    let isa_exit_service_total_lines = isa_exit_impls.iter().map(|i| i.production_lines).sum();

    Ok(CensusReport {
        schema: 1,
        total_production_lines,
        backend_specific_production_lines,
        shared_production_lines,
        lines_by_backend,
        lines_by_backend_and_role,
        lines_by_backend_and_kind,
        files,
        structural: StructuralReport {
            dispatch_outcome_matches: dispatch_matches,
            isa_exit_service_impls: isa_exit_impls,
            service_loop_entries: service_loops,
            carrier_bypass_entries: carrier_bypasses,
            counts_by_backend,
            totals,
            isa_exit_service_total_lines,
        },
        exemption_items: policy.exemption_items(),
        policy_retreats,
    })
}

fn base_policy(root: &Path, base: &str) -> Result<Option<Policy>, String> {
    let listed =
        crate::command::run_checked("git", ["ls-tree", base, "--", POLICY_PATH], Some(root))
            .map_err(|e| e.to_string())?;
    if listed.stdout.trim().is_empty() {
        return Ok(None);
    }
    let text = crate::command::run_checked(
        "git",
        ["show", &format!("{base}:{POLICY_PATH}")],
        Some(root),
    )
    .map_err(|e| e.to_string())?;
    Policy::parse(&text.stdout).map(Some)
}

fn base_tree(root: &Path, base: &str) -> Result<tempfile::TempDir, String> {
    let archive = std::process::Command::new("git")
        .args(["archive", base, "--", "crates"])
        .current_dir(root)
        .output()
        .map_err(|e| e.to_string())?;
    if !archive.status.success() {
        return Err(format!(
            "executor-census: cannot read base tree {base}: {}",
            String::from_utf8_lossy(&archive.stderr)
        ));
    }
    let temporary = tempfile::tempdir().map_err(|e| e.to_string())?;
    tar::Archive::new(archive.stdout.as_slice())
        .unpack(temporary.path())
        .map_err(|e| e.to_string())?;
    Ok(temporary)
}

fn detect_git_renames(root: &Path, base: &str) -> Vec<(String, String)> {
    let Ok(out) = crate::command::run_checked(
        "git",
        ["diff", "-M", "--name-status", base, "--", "crates"],
        Some(root),
    ) else {
        return Vec::new();
    };
    let mut renames = Vec::new();
    for line in out.stdout.lines() {
        let mut parts = line.split('\t');
        let Some(status) = parts.next() else {
            continue;
        };
        if status.starts_with('R')
            && let (Some(from), Some(to)) = (parts.next(), parts.next())
        {
            renames.push((from.to_owned(), to.to_owned()));
        }
    }
    renames
}

pub fn compute_delta(
    base_rev: &str,
    base: &CensusReport,
    head: &CensusReport,
    renames: &[(String, String)],
) -> DeltaReport {
    let base_files: BTreeMap<&str, &FileCensus> =
        base.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let head_files: BTreeMap<&str, &FileCensus> =
        head.files.iter().map(|f| (f.path.as_str(), f)).collect();

    let mut moved_from = BTreeSet::new();
    let mut moved_to = BTreeSet::new();
    let mut moved_files = Vec::new();
    let mut lines_moved_to_shared = 0u64;

    for (from, to) in renames {
        if let (Some(bf), Some(hf)) = (base_files.get(from.as_str()), head_files.get(to.as_str())) {
            moved_from.insert(from.as_str());
            moved_to.insert(to.as_str());
            if bf.backend.is_backend_specific() && hf.backend == Backend::Shared {
                lines_moved_to_shared += hf.production_lines;
            }
            moved_files.push(FileMove {
                from_path: from.clone(),
                to_path: to.clone(),
                from_backend: bf.backend,
                to_backend: hf.backend,
                base_production_lines: bf.production_lines,
                head_production_lines: hf.production_lines,
                delta_lines: hf.production_lines as i64 - bf.production_lines as i64,
            });
        }
    }

    let mut deleted_files_count = 0usize;
    let mut deleted_files_lines = 0u64;
    for (path, bf) in &base_files {
        if !head_files.contains_key(path) && !moved_from.contains(path) {
            deleted_files_count += 1;
            deleted_files_lines += bf.production_lines;
        }
    }

    let mut added_files_count = 0usize;
    let mut added_files_lines = 0u64;
    for (path, hf) in &head_files {
        if !base_files.contains_key(path) && !moved_to.contains(path) {
            added_files_count += 1;
            added_files_lines += hf.production_lines;
        }
    }

    let mut all_backends: BTreeSet<String> = base.lines_by_backend.keys().cloned().collect();
    all_backends.extend(head.lines_by_backend.keys().cloned());
    let mut backend_deltas = BTreeMap::new();
    let mut backend_role_deltas: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();

    for b in all_backends {
        let bv = base.lines_by_backend.get(&b).copied().unwrap_or(0) as i64;
        let hv = head.lines_by_backend.get(&b).copied().unwrap_or(0) as i64;
        if hv != bv {
            backend_deltas.insert(b.clone(), hv - bv);
        }
        let mut roles: BTreeSet<String> = base
            .lines_by_backend_and_role
            .get(&b)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        if let Some(hm) = head.lines_by_backend_and_role.get(&b) {
            roles.extend(hm.keys().cloned());
        }
        for r in roles {
            let br = base
                .lines_by_backend_and_role
                .get(&b)
                .and_then(|m| m.get(&r))
                .copied()
                .unwrap_or(0) as i64;
            let hr = head
                .lines_by_backend_and_role
                .get(&b)
                .and_then(|m| m.get(&r))
                .copied()
                .unwrap_or(0) as i64;
            if hr != br {
                backend_role_deltas
                    .entry(b.clone())
                    .or_default()
                    .insert(r, hr - br);
            }
        }
    }

    let mut structural_deltas = BTreeMap::new();
    for fam in StructuralFamily::COUNT_FAMILIES {
        let key = fam.as_str().to_owned();
        let bv = base.structural.totals.get(&key).copied().unwrap_or(0) as i64;
        let hv = head.structural.totals.get(&key).copied().unwrap_or(0) as i64;
        structural_deltas.insert(key, hv - bv);
    }

    DeltaReport {
        base: base_rev.to_owned(),
        total_production_lines_delta: head.total_production_lines as i64
            - base.total_production_lines as i64,
        backend_specific_lines_delta: head.backend_specific_production_lines as i64
            - base.backend_specific_production_lines as i64,
        shared_lines_delta: head.shared_production_lines as i64
            - base.shared_production_lines as i64,
        lines_moved_to_shared,
        deleted_files_count,
        deleted_files_lines,
        added_files_count,
        added_files_lines,
        moved_files,
        backend_deltas,
        backend_role_deltas,
        structural_deltas,
    }
}

fn admission_key(
    admission: &ExecutorCensusAdmission,
) -> Result<(StructuralFamily, String), String> {
    let family = StructuralFamily::parse(&admission.family).ok_or_else(|| {
        format!(
            "unknown executor_census_admissions family {:?}",
            admission.family
        )
    })?;
    if admission.subject.trim().is_empty() {
        return Err(format!(
            "executor_census_admissions entry has empty subject: {admission:?}"
        ));
    }
    if admission.reason.trim().is_empty() {
        return Err(format!(
            "executor_census_admissions entry for {} {} lacks a reason",
            family.as_str(),
            admission.subject
        ));
    }
    if admission.issue == 0 {
        return Err(format!(
            "executor_census_admissions entry for {} {} lacks a retiring issue",
            family.as_str(),
            admission.subject
        ));
    }
    if StructuralFamily::COUNT_FAMILIES.contains(&family)
        && Backend::parse(&admission.subject).is_none()
    {
        return Err(format!(
            "executor_census_admissions entry for {} names unknown backend {:?}",
            family.as_str(),
            admission.subject
        ));
    }
    Ok((family, admission.subject.clone()))
}

/// Ratchet structural counts, added policy exemptions, and live coverage
/// removals. Raw line counts are never ratcheted here.
pub fn ratchet(
    base: &CensusReport,
    head: &CensusReport,
    admissions: &[ExecutorCensusAdmission],
    inherited: &[ExecutorCensusAdmission],
) -> Result<(), String> {
    let mut fresh: BTreeMap<(StructuralFamily, String), &ExecutorCensusAdmission> = BTreeMap::new();
    let mut seen_keys = BTreeSet::new();
    for admission in admissions {
        let key = admission_key(admission)?;
        if !seen_keys.insert(key.clone()) {
            return Err(format!(
                "executor_census_admissions entry listed twice: {} {}",
                key.0.as_str(),
                key.1
            ));
        }
        if !inherited.contains(admission) {
            fresh.insert(key, admission);
        }
    }

    let mut used_fresh = BTreeSet::new();
    let mut failures = Vec::new();

    // 1. Structural count families (per backend).
    for fam in StructuralFamily::COUNT_FAMILIES {
        let fkey = fam.as_str();
        let base_map = base.structural.counts_by_backend.get(fkey);
        let head_map = head.structural.counts_by_backend.get(fkey);
        let mut backends: BTreeSet<&str> = BTreeSet::new();
        if let Some(m) = base_map {
            backends.extend(m.keys().map(String::as_str));
        }
        if let Some(m) = head_map {
            backends.extend(m.keys().map(String::as_str));
        }
        for backend in backends {
            let old = base_map.and_then(|m| m.get(backend)).copied().unwrap_or(0);
            let new = head_map.and_then(|m| m.get(backend)).copied().unwrap_or(0);
            if new <= old {
                continue;
            }
            let key = (fam, backend.to_owned());
            match fresh.get(&key) {
                Some(admission) if new <= admission.ceiling => {
                    used_fresh.insert(key);
                }
                Some(admission) => {
                    used_fresh.insert(key);
                    failures.push(format!(
                        "  {fkey} {backend}: {old} -> {new} exceeds admitted ceiling {}",
                        admission.ceiling
                    ));
                }
                None => {
                    failures.push(format!("  {fkey} {backend}: {old} -> {new}"));
                }
            }
        }
    }

    // 2. Each coverage reduction needs its own fresh admission.
    let added_exemptions = head
        .exemption_items
        .difference(&base.exemption_items)
        .map(|item| (item, "added policy exemption"));
    let live_retreats = head
        .policy_retreats
        .iter()
        .map(|item| (item, "removed live coverage"));
    for (item, change) in added_exemptions.chain(live_retreats) {
        match fresh.get(item) {
            Some(admission) if admission.ceiling >= 1 => {
                used_fresh.insert(item.clone());
            }
            Some(admission) => {
                used_fresh.insert(item.clone());
                failures.push(format!(
                    "  {} {}: {change} exceeds admitted ceiling {}",
                    item.0.as_str(),
                    item.1,
                    admission.ceiling
                ));
            }
            None => {
                failures.push(format!(
                    "  {} {}: {change} without admission",
                    item.0.as_str(),
                    item.1
                ));
            }
        }
    }

    // 3. Stale fresh admissions fail closed.
    for key in fresh.keys() {
        if !used_fresh.contains(key) {
            failures.push(format!(
                "  stale executor_census_admissions entry: {} {} admits no rise",
                key.0.as_str(),
                key.1
            ));
        }
    }

    if failures.is_empty() {
        return Ok(());
    }
    Err(format!(
        "executor census structural ratchet failed (#3950 / #3948):\n{}\nRetire the duplicate or move it into the shared executor. If it truly cannot move yet, add an `executor_census_admissions` entry (family, subject, ceiling, reason, retiring issue) to scripts/migrate/authority-moves.json",
        failures.join("\n")
    ))
}

fn format_signed(value: i64) -> String {
    if value > 0 {
        format!("+{value}")
    } else {
        value.to_string()
    }
}

pub fn render_report<W: Write>(
    writer: &mut W,
    report: &CensusReport,
    delta: Option<&DeltaReport>,
) -> Result<(), String> {
    let write_line = |w: &mut W, s: &str| writeln!(w, "{s}").map_err(|e| e.to_string());

    write_line(writer, "Executor Census (#3948 / #3950)")?;
    write_line(
        writer,
        &format!(
            "Production lines: total={}  backend-specific={}  shared={}",
            report.total_production_lines,
            report.backend_specific_production_lines,
            report.shared_production_lines
        ),
    )?;
    write_line(writer, "")?;
    write_line(writer, "Production lines by backend and kind (trend only):")?;
    write_line(
        writer,
        &format!(
            "{:<16} {:>9} {:>9} {:>9} {:>9} {:>12} {:>9}",
            "backend", "total", "shared", "duplicate", "mechanics", "memory_owner", "probe_bin"
        ),
    )?;
    for (backend, total) in &report.lines_by_backend {
        let kinds = report.lines_by_backend_and_kind.get(backend);
        let k = |name: &str| kinds.and_then(|m| m.get(name)).copied().unwrap_or(0);
        write_line(
            writer,
            &format!(
                "{:<16} {:>9} {:>9} {:>9} {:>9} {:>12} {:>9}",
                backend,
                total,
                k("shared"),
                k("duplicate"),
                k("mechanics"),
                k("memory_owner"),
                k("probe_bin")
            ),
        )?;
    }

    write_line(writer, "")?;
    write_line(writer, "Production lines by backend and role (trend only):")?;
    for (backend, roles) in &report.lines_by_backend_and_role {
        let parts: Vec<String> = roles.iter().map(|(r, n)| format!("{r}={n}")).collect();
        write_line(writer, &format!("  {backend}: {}", parts.join(", ")))?;
    }

    write_line(writer, "")?;
    write_line(writer, "Named structural counts (ratcheted):")?;
    for fam in StructuralFamily::COUNT_FAMILIES {
        let fkey = fam.as_str();
        let total = report.structural.totals.get(fkey).copied().unwrap_or(0);
        let per_backend: Vec<String> = report
            .structural
            .counts_by_backend
            .get(fkey)
            .map(|m| m.iter().map(|(b, c)| format!("{b}={c}")).collect())
            .unwrap_or_default();
        write_line(
            writer,
            &format!("  {fkey}: {total} ({})", per_backend.join(", ")),
        )?;
    }

    write_line(writer, "")?;
    write_line(
        writer,
        &format!(
            "IsaExitService implementors (total {} production lines):",
            report.structural.isa_exit_service_total_lines
        ),
    )?;
    for imp in &report.structural.isa_exit_service_impls {
        write_line(
            writer,
            &format!(
                "  [{}] {}::{} ({} production lines)",
                imp.backend, imp.file, imp.self_ty, imp.production_lines
            ),
        )?;
    }

    write_line(writer, "")?;
    write_line(writer, "Per-backend service-loop entry points:")?;
    for entry in &report.structural.service_loop_entries {
        write_line(
            writer,
            &format!(
                "  [{}] {}::{} ({})",
                entry.backend, entry.file, entry.symbol, entry.detector
            ),
        )?;
    }

    write_line(writer, "")?;
    write_line(
        writer,
        "Standalone binary and API entry points bypassing CarrierExecutor:",
    )?;
    for entry in &report.structural.carrier_bypass_entries {
        write_line(
            writer,
            &format!(
                "  [{}] {}::{} ({}, {})",
                entry.backend, entry.file, entry.symbol, entry.kind, entry.detector
            ),
        )?;
    }

    if let Some(d) = delta {
        write_line(writer, "")?;
        write_line(writer, &format!("Net moves and deletions vs {}:", d.base))?;
        write_line(
            writer,
            &format!(
                "  total_production_lines: {}  backend_specific: {}  shared: {}  moved_to_shared: {}",
                format_signed(d.total_production_lines_delta),
                format_signed(d.backend_specific_lines_delta),
                format_signed(d.shared_lines_delta),
                d.lines_moved_to_shared
            ),
        )?;
        write_line(
            writer,
            &format!(
                "  deleted_files: {} ({} lines)  added_files: {} ({} lines)  moved_files: {}",
                d.deleted_files_count,
                d.deleted_files_lines,
                d.added_files_count,
                d.added_files_lines,
                d.moved_files.len()
            ),
        )?;
        for mv in &d.moved_files {
            write_line(
                writer,
                &format!(
                    "    move: {} [{}] -> {} [{}] ({} -> {}, {})",
                    mv.from_path,
                    mv.from_backend,
                    mv.to_path,
                    mv.to_backend,
                    mv.base_production_lines,
                    mv.head_production_lines,
                    format_signed(mv.delta_lines)
                ),
            )?;
        }
        if !d.backend_deltas.is_empty() {
            let parts: Vec<String> = d
                .backend_deltas
                .iter()
                .map(|(b, v)| format!("{b}={}", format_signed(*v)))
                .collect();
            write_line(writer, &format!("  backend_deltas: {}", parts.join(", ")))?;
        }
        let s_parts: Vec<String> = d
            .structural_deltas
            .iter()
            .map(|(k, v)| format!("{k}={}", format_signed(*v)))
            .collect();
        write_line(
            writer,
            &format!("  structural_deltas: {}", s_parts.join(", ")),
        )?;
    }

    Ok(())
}

fn summary_line(report: &CensusReport) -> String {
    let parts: Vec<String> = StructuralFamily::COUNT_FAMILIES
        .into_iter()
        .map(|f| {
            let k = f.as_str();
            let v = report.structural.totals.get(k).copied().unwrap_or(0);
            format!("{k}={v}")
        })
        .collect();
    format!(
        "executor-census: {} (backend_lines={}, shared_lines={})",
        parts.join(" "),
        report.backend_specific_production_lines,
        report.shared_production_lines
    )
}

pub fn run<W: Write>(root: &Path, args: &ExecutorCensusArgs, writer: &mut W) -> Result<(), String> {
    let head_policy = Policy::load(root)?;
    let resolved_base = if args.check {
        crate::authority_debt::comparison_base(root, args.base.as_deref())
            .map_err(|e| e.to_string())?
    } else {
        args.base.clone()
    };

    let mut delta_report = None;
    let head = if let Some(base_rev) = &resolved_base {
        let base_pol = base_policy(root, base_rev)?;
        let tree = base_tree(root, base_rev)?;
        let effective_base_policy = base_pol.as_ref().unwrap_or(&head_policy);
        let mut base_report = scan(tree.path(), effective_base_policy, None)?;
        if base_pol.is_none() {
            // Initial introduction of policy: base predates the policy file, so
            // exemption sets start from head's policy (same rule as neutral_debt).
            base_report.exemption_items = head_policy.exemption_items();
        }
        let baseline = base_pol.as_ref().map(|policy| (policy, &base_report));
        let head = scan(root, &head_policy, baseline.filter(|_| args.check))?;
        if args.check {
            let head_moves = DebtMoves::load(root)?;
            let inherited_moves = DebtMoves::load_at(root, base_rev)?;
            ratchet(
                &base_report,
                &head,
                &head_moves.executor_census_admissions,
                &inherited_moves.executor_census_admissions,
            )?;
            writeln!(
                writer,
                "executor-census PR-base ratchet passed ({base_rev})"
            )
            .map_err(|e| e.to_string())?;
        }
        let renames = detect_git_renames(root, base_rev);
        delta_report = Some(compute_delta(base_rev, &base_report, &head, &renames));
        head
    } else {
        let head = scan(root, &head_policy, None)?;
        if args.check {
            writeln!(
                writer,
                "executor-census delta: no base provided; delta ratchet not applicable"
            )
            .map_err(|e| e.to_string())?;
        }
        head
    };

    if args.json {
        let combined = CombinedJsonReport {
            head,
            delta: delta_report,
        };
        let encoded = serde_json::to_string_pretty(&combined).map_err(|e| e.to_string())?;
        writeln!(writer, "{encoded}").map_err(|e| e.to_string())?;
    } else if args.check {
        writeln!(writer, "{}", summary_line(&head)).map_err(|e| e.to_string())?;
    } else {
        render_report(writer, &head, delta_report.as_ref())?;
    }

    Ok(())
}

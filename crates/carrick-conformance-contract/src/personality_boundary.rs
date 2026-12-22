//! Mechanical personality boundary checker.
//!
//! Enforces the substrate vs Linux personality separation per the accepted EL1 kernel design:
//! Substrate crates (MMU, run queues, timers, ASID/occupancy management, GIC) must never
//! depend on `carrick-abi` or designated Linux personality crates, and must not hard-code
//! production Linux errno literals (e.g. `-110`) or Linux errno/syscall symbols (`LINUX_*`, `SYS_*`, `ETIMEDOUT`, etc.).
//!
//! # Verification Principles & Architecture
//! 1. **AST-Level Lexical Scoping**: Evaluates `#[cfg(...)]` syntax trees. Code is only
//!    exempt when proven absent during production compilation (`test = false`). Conditions
//!    such as `#[cfg(not(test))]`, `#[cfg(any(test, feature = "prod"))]`, or feature flags
//!    containing "test" are fail-closed and scanned as production code.
//! 2. **Target Source Roots & Module Tree Traversal**: Traverses actual target entry points
//!    from Cargo metadata (including custom `[lib].path`, `[[bin]].path`, and build scripts)
//!    and out-of-line files (`mod foo;`, `#[path = "..."] mod bar;`), propagating lexical
//!    test-only context. Any unreferenced `.rs` files are fail-closed audited as production code.
//!    Configured substrate crates with zero scanned production files fail closed.
//! 3. **Authoritative Resolved Cargo Dependency Graph**:
//!    Traverses the full resolved Cargo dependency graph generated with `--all-features`
//!    to cover normal, build, target-conditioned, alias/renamed, and optional transitive edges.
//!    Dev-dependencies are scoped separately and excluded from the shipped closure.
//!    Unresolved graph nodes or missing packages fail closed as hard errors.
//! 4. **Macro TokenStream Inspection**: Inspects declarative macro definitions and macro
//!    invocations (`mac.tokens`) for forbidden literals and personality symbols.
//! 5. **Prose and Test Oracle Exemption**: Non-doc comments and doc attributes (`#[doc = "..."]`)
//!    are excluded from code checks to prevent false positives on prose. Test-only code
//!    (`#[cfg(test)]`, `#[test]`) is permitted to assert oracles against known Linux constants.

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use syn::spanned::Spanned;
use syn::visit::Visit;

/// Narrow transport guard while the broader carrier substrate split is pending.
pub fn check_carrier_root_exit_transport(root: &Path) -> Result<(), BoundaryError> {
    let path = root.join("crates/carrick-x86-carrier/src");
    let forbidden = [
        "carrick_personality_linux",
        "LinuxWaitStatus",
        "from_termination_status",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let mut report = CrateAuditReport {
        crate_name: "carrick-x86-carrier".to_owned(),
        ..Default::default()
    };
    let mut files = Vec::new();
    collect_rs_files(&path, &mut files)?;
    let mut visited = BTreeSet::new();
    for file in files {
        audit_source_file_tree(
            "carrick-x86-carrier",
            &file,
            0,
            &forbidden,
            &mut visited,
            &mut report,
        )?;
    }
    // This guard owns only wait lowering. The strict substrate audit retains
    // its broader rules; carrier EL1 imports are deferred to the seam split.
    report.source_violations.retain(|violation| {
        forbidden.contains(
            violation
                .symbol_or_literal
                .split_whitespace()
                .next()
                .unwrap_or(""),
        )
    });
    if !report.source_violations.is_empty() {
        return Err(BoundaryError::Violations {
            count: report.source_violations.len(),
            report: format!(
                "{}: carrier root exit must carry neutral TerminationStatus without Linux wait lowering",
                path.display()
            ),
        });
    }
    Ok(())
}

/// Default allowlist of substrate crates subject to boundary verification.
pub const DEFAULT_SUBSTRATE_ALLOWLIST: &[&str] = &[
    "carrick-core",
    "carrick-core-abi",
    "carrick-sched-core",
    "carrick-mmu-core",
    "carrick-signal-core",
    "carrick-timer-core",
    "carrick-fd-core",
    "carrick-pipe-core",
    "carrick-guest-arch",
    "carrick-personality-api",
    "carrick-el1",
];

/// Designated Linux personality or ABI crates forbidden in substrate dependency closures.
pub const FORBIDDEN_PERSONALITY_CRATES: &[&str] = &[
    "carrick-personality-linux",
    "carrick-el1-linux",
    "carrick-abi",
    "carrick-el1-abi",
    "carrick-signal-linux",
    "carrick-kernel",
    "carrick-syscall-abi",
];

/// Designated host or std-only platform crates forbidden in substrate dependency closures.
pub const FORBIDDEN_HOST_CRATES: &[&str] = &[
    "carrick-host",
    "carrick-portable",
    "carrick-host-bsd",
    "carrick-host-linux",
];

/// Known Linux errno symbol names forbidden in production substrate source code.
pub const FORBIDDEN_ERRNO_SYMBOLS: &[&str] = &[
    "ETIMEDOUT",
    "ETIMEDOUT_RESULT",
    "EAGAIN",
    "EINTR",
    "EINVAL",
    "ENOSYS",
    "EPERM",
    "ESRCH",
    "EBADF",
    "ECHILD",
    "EDEADLK",
    "ENOMEM",
    "EACCES",
    "EFAULT",
    "EBUSY",
    "EEXIST",
    "EXDEV",
    "ENODEV",
    "ENOTDIR",
    "EISDIR",
    "EMFILE",
    "ENFILE",
    "ENOTTY",
    "ETXTBSY",
    "EFBIG",
    "ENOSPC",
    "ESPIPE",
    "EROFS",
    "EMLINK",
    "EPIPE",
    "EDOM",
    "ERANGE",
    "LinuxErrno",
    "LinuxCloneFlags",
    "BlockedMask",
    "PendingSignals",
    "AltStack",
    "RobustListHead",
    "clone_flags",
    "blocked_mask",
    "clear_child_tid",
    "visible_tid",
    "robust_head",
    "sigset_bits",
    "eventfd_flags",
    "epoll_events",
    "SIG_BLOCK",
    "SIG_UNBLOCK",
    "SIG_SETMASK",
    "SIGKILL",
    "SIGSTOP",
    "FD_CLOEXEC",
    "O_CLOEXEC",
    "O_RDONLY",
    "O_WRONLY",
    "O_RDWR",
    "O_APPEND",
    "O_CREAT",
    "O_TRUNC",
    "O_EXCL",
    "O_DIRECTORY",
    "O_NOFOLLOW",
    "ENOENT",
    "ENAMETOOLONG",
    "ESTALE",
    "EFD_SEMAPHORE",
    "EFD_NONBLOCK",
    "EFD_CLOEXEC",
    "EPOLLIN",
    "EPOLLOUT",
    "EPOLLERR",
    "EPOLLHUP",
    "EPOLLET",
    "EPOLLONESHOT",
];

#[derive(Debug, ::thiserror::Error)]
pub enum BoundaryError {
    #[error("allowlisted substrate crate `{crate_name}` was not found in metadata at {}", path.display())]
    MissingCrate { crate_name: String, path: PathBuf },
    #[error("dependency `{dep_name}` for crate `{crate_name}` specifies missing path manifest {}", path.display())]
    MissingPathManifest {
        crate_name: String,
        dep_name: String,
        path: PathBuf,
    },
    #[error(
        "cargo metadata not provided; please provide --metadata-file <path> or generate <root>/target/cargo-metadata.json with 'cargo metadata --locked --offline --all-features --format-version 1'"
    )]
    MissingMetadata,
    #[error("Cargo metadata does not belong to workspace {}", root.display())]
    MetadataWorkspaceMismatch { root: PathBuf },
    #[error("cannot parse cargo metadata JSON: {source}")]
    MetadataJson {
        #[source]
        source: serde_json::Error,
    },
    #[error("unresolved cargo dependency graph for crate `{crate_name}`")]
    UnresolvedDependencyGraph { crate_name: String },
    #[error("configured substrate crate `{crate_name}` has zero scanned production source files")]
    NoScannedSourceFiles { crate_name: String },
    #[error("cannot read file {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot parse TOML at {}: {source}", path.display())]
    Toml {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("cannot parse Rust source at {}: {source}", path.display())]
    Syn {
        path: PathBuf,
        #[source]
        source: syn::Error,
    },
    #[error("substrate boundary violations detected ({count} violation(s)):\n{report}")]
    Violations { count: usize, report: String },
}

/// Configuration for boundary check execution.
#[derive(Clone, Debug)]
pub struct BoundaryConfig {
    pub substrate_allowlist: Vec<String>,
    pub forbidden_personality_crates: Vec<String>,
    pub forbidden_host_crates: Vec<String>,
    pub forbidden_errno_symbols: Vec<String>,
    pub metadata_file: Option<PathBuf>,
    pub metadata_json: Option<String>,
    pub custom_metadata_json: Option<String>,
}

impl Default for BoundaryConfig {
    fn default() -> Self {
        Self {
            substrate_allowlist: DEFAULT_SUBSTRATE_ALLOWLIST
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            forbidden_personality_crates: FORBIDDEN_PERSONALITY_CRATES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            forbidden_host_crates: FORBIDDEN_HOST_CRATES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            forbidden_errno_symbols: FORBIDDEN_ERRNO_SYMBOLS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            metadata_file: None,
            metadata_json: None,
            custom_metadata_json: None,
        }
    }
}

/// A forbidden dependency edge reaching a personality or host crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyViolation {
    pub substrate_crate: String,
    pub forbidden_crate: String,
    pub dependency_chain: Vec<String>,
    pub edge_kind: String,
    pub violation_kind: String,
}

/// A forbidden literal or symbol found in production source code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceViolation {
    pub substrate_crate: String,
    pub file_path: PathBuf,
    pub line: usize,
    pub column: usize,
    pub symbol_or_literal: String,
    pub reason: String,
}

/// Audit report for one substrate crate.
#[derive(Clone, Debug, Default)]
pub struct CrateAuditReport {
    pub crate_name: String,
    pub crate_path: PathBuf,
    pub shipped_dependency_closure: Vec<String>,
    pub dev_dependencies_scope: Vec<String>,
    pub scanned_source_files: Vec<PathBuf>,
    pub dependency_violations: Vec<DependencyViolation>,
    pub source_violations: Vec<SourceViolation>,
}

impl CrateAuditReport {
    pub fn is_clean(&self) -> bool {
        self.dependency_violations.is_empty() && self.source_violations.is_empty()
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CargoMetadata {
    #[serde(default)]
    pub packages: Vec<MetadataPackage>,
    #[serde(default)]
    pub resolve: Option<MetadataResolve>,
    #[serde(default)]
    pub workspace_root: Option<String>,
    #[serde(default)]
    pub target_directory: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetadataPackage {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub manifest_path: String,
    #[serde(default)]
    pub targets: Vec<MetadataTarget>,
    #[serde(default)]
    pub dependencies: Vec<MetadataDependency>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetadataTarget {
    #[serde(default)]
    pub kind: Vec<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub src_path: String,
    #[serde(default)]
    pub edition: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetadataDependency {
    pub name: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub req: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub rename: Option<String>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetadataResolve {
    #[serde(default)]
    pub nodes: Vec<MetadataResolveNode>,
    #[serde(default)]
    pub root: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetadataResolveNode {
    pub id: String,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub deps: Vec<MetadataResolveDep>,
    #[serde(default)]
    pub features: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetadataResolveDep {
    pub name: String,
    pub pkg: String,
    #[serde(default)]
    pub dep_kinds: Vec<MetadataDepKind>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetadataDepKind {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
}

/// Check all allowlisted substrate crates in the workspace at `root`.
pub fn check_substrate_boundary(
    root: &Path,
    config: &BoundaryConfig,
) -> Result<Vec<CrateAuditReport>, BoundaryError> {
    let metadata: CargoMetadata = if let Some(custom_json) = &config.custom_metadata_json {
        serde_json::from_str(custom_json)
            .map_err(|source| BoundaryError::MetadataJson { source })?
    } else if let Some(meta_json) = &config.metadata_json {
        serde_json::from_str(meta_json).map_err(|source| BoundaryError::MetadataJson { source })?
    } else if let Some(meta_file) = &config.metadata_file {
        let content = fs::read_to_string(meta_file).map_err(|source| BoundaryError::Io {
            path: meta_file.clone(),
            source,
        })?;
        serde_json::from_str(&content).map_err(|source| BoundaryError::MetadataJson { source })?
    } else {
        let default_target_meta = root.join("target").join("cargo-metadata.json");
        if default_target_meta.exists() {
            let content =
                fs::read_to_string(&default_target_meta).map_err(|source| BoundaryError::Io {
                    path: default_target_meta.clone(),
                    source,
                })?;
            serde_json::from_str(&content)
                .map_err(|source| BoundaryError::MetadataJson { source })?
        } else {
            return Err(BoundaryError::MissingMetadata);
        }
    };

    let canonical_root = fs::canonicalize(root).map_err(|source| BoundaryError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    let metadata_root = metadata
        .workspace_root
        .as_deref()
        .and_then(|path| fs::canonicalize(path).ok());
    if metadata_root.as_ref() != Some(&canonical_root) {
        return Err(BoundaryError::MetadataWorkspaceMismatch {
            root: root.to_path_buf(),
        });
    }

    let forbidden_crates: BTreeSet<String> = config
        .forbidden_personality_crates
        .iter()
        .cloned()
        .collect();
    let forbidden_host_crates: BTreeSet<String> =
        config.forbidden_host_crates.iter().cloned().collect();
    let forbidden_symbols: BTreeSet<String> =
        config.forbidden_errno_symbols.iter().cloned().collect();

    let mut reports = Vec::new();
    let mut total_violations = 0;
    let mut violation_messages = Vec::new();

    for crate_name in &config.substrate_allowlist {
        // Execution transport must not acquire Linux-shaped object owners,
        // even through a renamed or transitive dependency.
        let mut root_forbidden = forbidden_crates.clone();
        if matches!(
            crate_name.as_str(),
            "carrick-core-abi" | "carrick-personality-api"
        ) {
            root_forbidden.extend([
                "carrick-fd-core".to_string(),
                "carrick-pipe-core".to_string(),
                "carrick-inotify-core".to_string(),
            ]);
        }
        let mut report = CrateAuditReport {
            crate_name: crate_name.clone(),
            ..Default::default()
        };

        // 1. Audit Dependency Closure via Resolved Metadata
        let mixed_el1 = crate_name == "carrick-el1";
        let el1_forbidden = forbidden_crates
            .iter()
            // The image binds both the neutral owner and its Linux client.
            // Its neutral modules are independently checked below; permitting
            // the image dependency never permits a substrate import of it.
            // Cut C1 (#3737) moves Linux layout constants into `carrick-abi`,
            // which `carrick-personality-linux` imports; Cut C3 (#3734)
            // deletes this `mixed_el1` carve-out entirely.
            .filter(|name| {
                !matches!(
                    name.as_str(),
                    "carrick-abi"
                        | "carrick-el1-abi"
                        | "carrick-personality-linux"
                        | "carrick-syscall-abi"
                )
            })
            .cloned()
            .collect();
        let substrate_pkg = audit_crate_dependencies_metadata(
            root,
            crate_name,
            &metadata,
            if mixed_el1 {
                &el1_forbidden
            } else {
                &root_forbidden
            },
            &forbidden_host_crates,
            &mut report,
        )?;

        report.crate_path = PathBuf::from(&substrate_pkg.manifest_path)
            .parent()
            .unwrap_or_else(|| Path::new(crate_name))
            .to_path_buf();

        // 2. Audit Source Code via Target Roots and Module Tree Traversal
        if mixed_el1 {
            audit_el1_modules(&report.crate_path.clone(), &forbidden_symbols, &mut report)?;
        } else {
            audit_crate_source(crate_name, substrate_pkg, &forbidden_symbols, &mut report)?;
        }

        // Fail-closed: check that at least 1 production source file was scanned
        if report.scanned_source_files.is_empty() {
            return Err(BoundaryError::NoScannedSourceFiles {
                crate_name: crate_name.clone(),
            });
        }

        for dv in &report.dependency_violations {
            total_violations += 1;
            violation_messages.push(format!(
                "  [DEP] crate `{}` reaches forbidden {} crate `{}` via {} edge: {}",
                dv.substrate_crate,
                dv.violation_kind,
                dv.forbidden_crate,
                dv.edge_kind,
                dv.dependency_chain.join(" -> ")
            ));
        }

        for sv in &report.source_violations {
            total_violations += 1;
            violation_messages.push(format!(
                "  [SRC] {}:{}:{}: crate `{}`: forbidden code `{}` ({})",
                sv.file_path.display(),
                sv.line,
                sv.column,
                sv.substrate_crate,
                sv.symbol_or_literal,
                sv.reason
            ));
        }

        reports.push(report);
    }

    if total_violations > 0 {
        return Err(BoundaryError::Violations {
            count: total_violations,
            report: violation_messages.join("\n"),
        });
    }

    Ok(reports)
}

fn audit_crate_dependencies_metadata<'a>(
    root: &Path,
    substrate_crate: &str,
    metadata: &'a CargoMetadata,
    forbidden_crates: &BTreeSet<String>,
    forbidden_host_crates: &BTreeSet<String>,
    report: &mut CrateAuditReport,
) -> Result<&'a MetadataPackage, BoundaryError> {
    let substrate_pkg = metadata
        .packages
        .iter()
        .find(|p| {
            let expected = root.join("crates").join(substrate_crate).join("Cargo.toml");
            p.name == substrate_crate
                && fs::canonicalize(&p.manifest_path)
                    .ok()
                    .zip(fs::canonicalize(expected).ok())
                    .is_some_and(|(actual, expected)| actual == expected)
        })
        .ok_or_else(|| {
            let crate_dir = root.join("crates").join(substrate_crate);
            BoundaryError::MissingCrate {
                crate_name: substrate_crate.to_string(),
                path: crate_dir,
            }
        })?;

    let resolve =
        metadata
            .resolve
            .as_ref()
            .ok_or_else(|| BoundaryError::UnresolvedDependencyGraph {
                crate_name: substrate_crate.to_string(),
            })?;

    let mut pkg_index: std::collections::BTreeMap<&str, &MetadataPackage> =
        std::collections::BTreeMap::new();
    for pkg in &metadata.packages {
        pkg_index.insert(&pkg.id, pkg);
    }

    let mut node_index: std::collections::BTreeMap<&str, &MetadataResolveNode> =
        std::collections::BTreeMap::new();
    for node in &resolve.nodes {
        node_index.insert(&node.id, node);
    }

    let substrate_node = node_index.get(substrate_pkg.id.as_str()).ok_or_else(|| {
        BoundaryError::UnresolvedDependencyGraph {
            crate_name: substrate_crate.to_string(),
        }
    })?;

    // Verify declared non-dev dependencies are resolved in the graph
    for dep in &substrate_pkg.dependencies {
        let is_dev = dep.kind.as_deref() == Some("dev");
        if !is_dev {
            let is_resolved = substrate_node.deps.iter().any(|d| {
                d.name == dep.name
                    || d.name == dep.name.replace('-', "_")
                    || dep.rename.as_deref() == Some(&d.name)
            });
            if !is_resolved && !dep.optional {
                return Err(BoundaryError::UnresolvedDependencyGraph {
                    crate_name: dep.name.clone(),
                });
            }
        }
    }

    let mut visited = BTreeSet::new();
    let mut shipped_closure = BTreeSet::new();
    let mut dev_scope = BTreeSet::new();
    let mut queue = VecDeque::new();

    visited.insert(substrate_pkg.id.clone());

    // Inspect direct dependencies of substrate crate
    for dep in &substrate_node.deps {
        let dev_only = !dep.dep_kinds.is_empty()
            && dep
                .dep_kinds
                .iter()
                .all(|dk| dk.kind.as_deref() == Some("dev"));

        let target_pkg = match pkg_index.get(dep.pkg.as_str()) {
            Some(p) => p,
            None => {
                return Err(BoundaryError::UnresolvedDependencyGraph {
                    crate_name: dep.name.clone(),
                });
            }
        };

        if dev_only {
            dev_scope.insert(target_pkg.name.clone());
        } else {
            shipped_closure.insert(target_pkg.name.clone());

            let is_renamed =
                dep.name != target_pkg.name && dep.name != target_pkg.name.replace('-', "_");
            let dep_display = if is_renamed {
                format!("{}(renamed:{})", dep.name, target_pkg.name)
            } else {
                target_pkg.name.clone()
            };

            let edge_kind = dep
                .dep_kinds
                .first()
                .map(|dk| match (&dk.kind, &dk.target) {
                    (Some(k), Some(t)) => format!("{}({})", k, t),
                    (Some(k), None) => k.clone(),
                    (None, Some(t)) => format!("target({})", t),
                    (None, None) => "normal".to_string(),
                })
                .unwrap_or_else(|| "normal".to_string());

            let chain = vec![substrate_crate.to_string(), dep_display];

            let violation_kind = if forbidden_crates.contains(&target_pkg.name) {
                Some("personality")
            } else if forbidden_host_crates.contains(&target_pkg.name) {
                Some("host")
            } else {
                None
            };

            if let Some(kind) = violation_kind {
                report.dependency_violations.push(DependencyViolation {
                    substrate_crate: substrate_crate.to_string(),
                    forbidden_crate: target_pkg.name.clone(),
                    dependency_chain: chain.clone(),
                    edge_kind,
                    violation_kind: kind.to_string(),
                });
            }

            if visited.insert(dep.pkg.clone()) {
                queue.push_back((dep.pkg.clone(), chain));
            }
        }
    }

    // Traverse transitive dependencies (non-dev edges only)
    while let Some((curr_pkg_id, chain)) = queue.pop_front() {
        let curr_node = node_index.get(curr_pkg_id.as_str()).ok_or_else(|| {
            BoundaryError::UnresolvedDependencyGraph {
                crate_name: curr_pkg_id.clone(),
            }
        })?;

        for dep in &curr_node.deps {
            let dev_only = !dep.dep_kinds.is_empty()
                && dep
                    .dep_kinds
                    .iter()
                    .all(|dk| dk.kind.as_deref() == Some("dev"));

            if dev_only {
                continue;
            }

            let target_pkg = match pkg_index.get(dep.pkg.as_str()) {
                Some(p) => p,
                None => {
                    return Err(BoundaryError::UnresolvedDependencyGraph {
                        crate_name: dep.name.clone(),
                    });
                }
            };

            shipped_closure.insert(target_pkg.name.clone());

            let is_renamed =
                dep.name != target_pkg.name && dep.name != target_pkg.name.replace('-', "_");
            let dep_display = if is_renamed {
                format!("{}(renamed:{})", dep.name, target_pkg.name)
            } else {
                target_pkg.name.clone()
            };

            let edge_kind = dep
                .dep_kinds
                .first()
                .map(|dk| match (&dk.kind, &dk.target) {
                    (Some(k), Some(t)) => format!("{}({})", k, t),
                    (Some(k), None) => k.clone(),
                    (None, Some(t)) => format!("target({})", t),
                    (None, None) => "normal".to_string(),
                })
                .unwrap_or_else(|| "normal".to_string());

            let mut next_chain = chain.clone();
            next_chain.push(dep_display);

            let violation_kind = if forbidden_crates.contains(&target_pkg.name) {
                Some("personality")
            } else if forbidden_host_crates.contains(&target_pkg.name) {
                Some("host")
            } else {
                None
            };

            if let Some(kind) = violation_kind {
                let already_reported = report.dependency_violations.iter().any(|v| {
                    v.forbidden_crate == target_pkg.name && v.dependency_chain == next_chain
                });
                if !already_reported {
                    report.dependency_violations.push(DependencyViolation {
                        substrate_crate: substrate_crate.to_string(),
                        forbidden_crate: target_pkg.name.clone(),
                        dependency_chain: next_chain.clone(),
                        edge_kind,
                        violation_kind: kind.to_string(),
                    });
                }
            }

            if visited.insert(dep.pkg.clone()) {
                queue.push_back((dep.pkg.clone(), next_chain));
            }
        }
    }

    report.shipped_dependency_closure = shipped_closure.into_iter().collect();
    report.dev_dependencies_scope = dev_scope.into_iter().collect();

    Ok(substrate_pkg)
}

// ---------------------------------------------------------------------------
// CFG Syntax Parsing & Evaluation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum CfgExpr {
    Test,
    Not(Box<CfgExpr>),
    All(Vec<CfgExpr>),
    Any(Vec<CfgExpr>),
    Other(String),
}

impl CfgExpr {
    /// Evaluates whether this cfg expression is PROVEN FALSE in production builds (when `test = false`).
    /// Returns `true` if proven absent in production (exempt from scanning).
    /// Returns `false` if it could be active in production (must be scanned).
    fn is_proven_absent_in_production(&self) -> bool {
        match self {
            CfgExpr::Test => true,
            CfgExpr::Other(_) => false,
            CfgExpr::Not(_) => {
                // not(test) -> true in production (NOT absent).
                // not(other) -> could be true in production (NOT absent).
                false
            }
            CfgExpr::All(items) => {
                // all(P1, P2, ...): if ANY item is proven absent (false), the entire conjunction is false!
                items
                    .iter()
                    .any(|item| item.is_proven_absent_in_production())
            }
            CfgExpr::Any(items) => {
                // any(P1, P2, ...): only if ALL items are proven absent (false) is the disjunction false!
                !items.is_empty()
                    && items
                        .iter()
                        .all(|item| item.is_proven_absent_in_production())
            }
        }
    }
}

fn parse_cfg_meta(meta: &syn::Meta) -> Option<CfgExpr> {
    match meta {
        syn::Meta::Path(p) => {
            if p.is_ident("test") {
                Some(CfgExpr::Test)
            } else {
                Some(CfgExpr::Other(quote_to_string(p)))
            }
        }
        syn::Meta::List(list) => {
            if list.path.is_ident("not") {
                let nested: syn::Meta = list.parse_args().ok()?;
                let inner = parse_cfg_meta(&nested)?;
                Some(CfgExpr::Not(Box::new(inner)))
            } else if list.path.is_ident("all") {
                let nested_metas: syn::punctuated::Punctuated<syn::Meta, syn::Token![,]> = list
                    .parse_args_with(syn::punctuated::Punctuated::parse_terminated)
                    .ok()?;
                let items = nested_metas.iter().filter_map(parse_cfg_meta).collect();
                Some(CfgExpr::All(items))
            } else if list.path.is_ident("any") {
                let nested_metas: syn::punctuated::Punctuated<syn::Meta, syn::Token![,]> = list
                    .parse_args_with(syn::punctuated::Punctuated::parse_terminated)
                    .ok()?;
                let items = nested_metas.iter().filter_map(parse_cfg_meta).collect();
                Some(CfgExpr::Any(items))
            } else {
                Some(CfgExpr::Other(quote_to_string(list)))
            }
        }
        syn::Meta::NameValue(nv) => Some(CfgExpr::Other(quote_to_string(nv))),
    }
}

fn quote_to_string<T: syn::spanned::Spanned>(node: &T) -> String {
    let _ = node;
    "cfg_term".to_string()
}

fn is_attribute_proven_test_only(attr: &syn::Attribute) -> bool {
    if attr.path().is_ident("test") {
        return true;
    }
    if let Some(ident) = attr.path().get_ident()
        && ident.to_string().ends_with("test")
    {
        return true;
    }
    if attr.path().is_ident("cfg")
        && let syn::Meta::List(list) = &attr.meta
        && let Ok(nested) = list.parse_args::<syn::Meta>()
        && let Some(cfg_expr) = parse_cfg_meta(&nested)
    {
        return cfg_expr.is_proven_absent_in_production();
    }
    false
}

fn has_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(is_attribute_proven_test_only)
}

// ---------------------------------------------------------------------------
// Source Code & Module Tree Traversal
// ---------------------------------------------------------------------------

/// The EL1 runtime is still mixed: the untouched fault/memory migration
/// (`fault.rs`, `memory.rs` and its `memory/reservations.rs` child) is not
/// substrate. The
/// Linux client and image binary live in `carrick-el1-linux`, which no neutral
/// module may name. Everything else (including orphan files) is checked, and
/// every required neutral root must exist. The shared-record ABI is permitted
/// here; this does not certify that crate as neutral substrate.
fn audit_el1_modules(
    crate_dir: &Path,
    forbidden_symbols: &BTreeSet<String>,
    report: &mut CrateAuditReport,
) -> Result<(), BoundaryError> {
    let src = crate_dir.join("src");
    let mut visited = BTreeSet::new();
    let mut symbols = forbidden_symbols.clone();
    symbols.extend(
        [
            "personality",
            "inotify",
            "memory",
            "fault",
            "dispatch_syscall",
            "serve_futex",
            "carrick_inotify_core",
            "carrick_personality_linux",
            "carrick_el1_linux",
        ]
        .map(str::to_string),
    );
    for name in ["substrate/mod.rs", "alloc.rs", "lock.rs"] {
        audit_source_file_tree(
            "carrick-el1",
            &src.join(name),
            0,
            &symbols,
            &mut visited,
            report,
        )?;
    }
    let mut files = Vec::new();
    collect_rs_files(&src, &mut files)?;
    for path in files {
        let relative = path.strip_prefix(&src).unwrap_or(&path);
        if relative.to_str().is_some_and(|name| {
            ["lib.rs", "fault.rs", "memory.rs", "memory/reservations.rs"].contains(&name)
        }) {
            continue;
        }
        let canonical = fs::canonicalize(&path).unwrap_or(path.clone());
        if !visited.contains(&canonical) {
            audit_source_file_tree("carrick-el1", &path, 0, &symbols, &mut visited, report)?;
        }
    }
    Ok(())
}

fn audit_crate_source(
    substrate_crate: &str,
    substrate_pkg: &MetadataPackage,
    forbidden_symbols: &BTreeSet<String>,
    report: &mut CrateAuditReport,
) -> Result<(), BoundaryError> {
    let manifest_path = Path::new(&substrate_pkg.manifest_path);
    let crate_dir = manifest_path.parent().unwrap_or(Path::new("."));

    let mut prod_root_files = Vec::new();

    // 1. Identify production target source files from Cargo metadata
    for target in &substrate_pkg.targets {
        let is_prod = target.kind.iter().any(|k| {
            matches!(
                k.as_str(),
                "lib"
                    | "rlib"
                    | "dylib"
                    | "cdylib"
                    | "staticlib"
                    | "bin"
                    | "custom-build"
                    | "proc-macro"
            )
        });
        if is_prod {
            let p = PathBuf::from(&target.src_path);
            let resolved_p = if p.is_absolute() {
                p
            } else {
                crate_dir.join(p)
            };
            if !prod_root_files.contains(&resolved_p) {
                prod_root_files.push(resolved_p);
            }
        }
    }

    if prod_root_files.is_empty() {
        return Err(BoundaryError::NoScannedSourceFiles {
            crate_name: substrate_crate.to_string(),
        });
    }

    let mut visited_files = BTreeSet::new();

    // Scan each production root file and its module tree
    for root_file in &prod_root_files {
        audit_source_file_tree(
            substrate_crate,
            root_file,
            0, // initial test_depth = 0 (production)
            forbidden_symbols,
            &mut visited_files,
            report,
        )?;
    }

    // Collect all .rs files in src/ and crate_dir for orphan / fail-closed scan
    let mut all_rs_files = Vec::new();
    let src_dir = crate_dir.join("src");
    if src_dir.is_dir() {
        collect_rs_files(&src_dir, &mut all_rs_files)?;
    }
    if let Ok(entries) = fs::read_dir(crate_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
                all_rs_files.push(path);
            }
        }
    }
    all_rs_files.sort();

    // Fail-closed: scan any orphaned .rs files that were not reached by module walk
    for unvisited in all_rs_files {
        let canonical_unvisited = fs::canonicalize(&unvisited).unwrap_or(unvisited.clone());
        if !visited_files.contains(&canonical_unvisited) {
            audit_source_file_tree(
                substrate_crate,
                &unvisited,
                0, // unreferenced file is scanned as production
                forbidden_symbols,
                &mut visited_files,
                report,
            )?;
        }
    }

    Ok(())
}

fn audit_source_file_tree(
    substrate_crate: &str,
    file_path: &Path,
    inherited_test_depth: usize,
    forbidden_symbols: &BTreeSet<String>,
    visited_files: &mut BTreeSet<PathBuf>,
    report: &mut CrateAuditReport,
) -> Result<(), BoundaryError> {
    let canonical = fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf());
    visited_files.insert(canonical);

    if !report
        .scanned_source_files
        .contains(&file_path.to_path_buf())
    {
        report.scanned_source_files.push(file_path.to_path_buf());
    }

    let content = fs::read_to_string(file_path).map_err(|source| BoundaryError::Io {
        path: file_path.to_path_buf(),
        source,
    })?;

    let source_lines: Vec<String> = content.lines().map(|s| s.to_string()).collect();

    let parsed_file: syn::File =
        syn::parse_file(&content).map_err(|source| BoundaryError::Syn {
            path: file_path.to_path_buf(),
            source,
        })?;

    let mut visitor = SourceCheckerVisitor {
        substrate_crate,
        file_path,
        source_lines: &source_lines,
        test_depth: inherited_test_depth,
        violations: Vec::new(),
        forbidden_symbols,
        out_of_line_modules: Vec::new(),
    };

    visitor.visit_file(&parsed_file);

    report.source_violations.extend(visitor.violations);

    // Recursively walk out-of-line modules (`mod foo;`, `#[path = "..."] mod bar;`)
    let file_dir = file_path.parent().unwrap_or(file_path);
    let stem = file_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");

    for out_mod in visitor.out_of_line_modules {
        let child_test_depth = if out_mod.is_test_only {
            inherited_test_depth + 1
        } else {
            inherited_test_depth
        };

        let target_file_opt = resolve_module_file(
            file_dir,
            stem,
            &out_mod.name,
            out_mod.custom_path.as_deref(),
        );

        match target_file_opt {
            Some(target_file) => {
                if target_file.exists() {
                    audit_source_file_tree(
                        substrate_crate,
                        &target_file,
                        child_test_depth,
                        forbidden_symbols,
                        visited_files,
                        report,
                    )?;
                } else {
                    return Err(BoundaryError::MissingPathManifest {
                        crate_name: substrate_crate.to_string(),
                        dep_name: out_mod.name.clone(),
                        path: target_file,
                    });
                }
            }
            None => {
                let expected = file_dir.join(format!("{}.rs", out_mod.name));
                return Err(BoundaryError::MissingPathManifest {
                    crate_name: substrate_crate.to_string(),
                    dep_name: out_mod.name.clone(),
                    path: expected,
                });
            }
        }
    }

    Ok(())
}

struct OutOfLineModule {
    name: String,
    custom_path: Option<String>,
    is_test_only: bool,
}

fn resolve_module_file(
    file_dir: &Path,
    stem: &str,
    mod_name: &str,
    custom_path: Option<&str>,
) -> Option<PathBuf> {
    if let Some(cp) = custom_path {
        return Some(file_dir.join(cp));
    }

    if stem == "lib" || stem == "main" || stem == "mod" {
        let direct = file_dir.join(format!("{mod_name}.rs"));
        if direct.exists() {
            return Some(direct);
        }
        let nested = file_dir.join(mod_name).join("mod.rs");
        if nested.exists() {
            return Some(nested);
        }
        Some(direct)
    } else {
        let sibling_direct = file_dir.join(stem).join(format!("{mod_name}.rs"));
        if sibling_direct.exists() {
            return Some(sibling_direct);
        }
        let sibling_nested = file_dir.join(stem).join(mod_name).join("mod.rs");
        if sibling_nested.exists() {
            return Some(sibling_nested);
        }
        let direct = file_dir.join(format!("{mod_name}.rs"));
        if direct.exists() {
            return Some(direct);
        }
        Some(sibling_direct)
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), BoundaryError> {
    if !dir.is_dir() {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|source| BoundaryError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| BoundaryError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// AST Visitor for Forbidden Literals & Symbols
// ---------------------------------------------------------------------------

struct SourceCheckerVisitor<'a> {
    substrate_crate: &'a str,
    file_path: &'a Path,
    #[allow(dead_code)]
    source_lines: &'a [String],
    test_depth: usize,
    violations: Vec<SourceViolation>,
    forbidden_symbols: &'a BTreeSet<String>,
    out_of_line_modules: Vec<OutOfLineModule>,
}

impl<'a> SourceCheckerVisitor<'a> {
    fn is_in_test_context(&self) -> bool {
        self.test_depth > 0
    }

    fn check_el1_path(&mut self, parts: &[String], span: proc_macro2::Span) {
        if self.substrate_crate != "carrick-el1" || self.is_in_test_context() || parts.is_empty() {
            return;
        }
        let mut resolved = Vec::new();
        let mut rest = parts;
        if parts[0] == "crate" {
            rest = &parts[1..];
        } else if parts[0] == "super" {
            let canonical =
                fs::canonicalize(self.file_path).unwrap_or_else(|_| self.file_path.to_path_buf());
            let text = canonical.to_string_lossy();
            let relative = text.rsplit("/src/").next().unwrap_or("");
            let module = relative.trim_end_matches(".rs").trim_end_matches("/mod");
            resolved = module.split('/').map(str::to_string).collect();
            if matches!(relative, "file.rs" | "sched.rs" | "sched/hw.rs") {
                resolved.insert(0, "substrate".to_string());
            }
            while rest.first().is_some_and(|p| p == "super") {
                resolved.pop();
                rest = &rest[1..];
            }
        } else if parts[0] == "carrick_personality_linux" {
            resolved.push("personality".to_string());
        } else {
            return;
        }
        resolved.extend_from_slice(rest);
        if !resolved.first().is_some_and(|p| {
            matches!(
                p.as_str(),
                "substrate" | "alloc" | "lock" | "rust_alloc" | "isa"
            )
        }) {
            let start = span.start();
            self.violations.push(SourceViolation {
                substrate_crate: self.substrate_crate.to_string(), file_path: self.file_path.to_path_buf(),
                line: start.line, column: start.column, symbol_or_literal: parts.join("::"),
                reason: "EL1 substrate may reference only neutral modules, never a root personality facade".to_string(),
            });
        }
    }

    fn check_el1_use(&mut self, tree: &syn::UseTree, prefix: &mut Vec<String>) {
        use syn::spanned::Spanned;
        match tree {
            syn::UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.check_el1_use(&p.tree, prefix);
                prefix.pop();
            }
            syn::UseTree::Group(g) => {
                for t in &g.items {
                    self.check_el1_use(t, prefix);
                }
            }
            syn::UseTree::Name(n) => {
                prefix.push(n.ident.to_string());
                self.check_el1_path(prefix, tree.span());
                prefix.pop();
            }
            syn::UseTree::Rename(n) => {
                prefix.push(n.ident.to_string());
                self.check_el1_path(prefix, tree.span());
                prefix.pop();
            }
            syn::UseTree::Glob(_) => {
                self.check_el1_path(prefix, tree.span());
            }
        }
    }

    fn check_span_for_symbol(&mut self, ident: &syn::Ident) {
        if self.is_in_test_context() {
            return;
        }
        let name = ident.to_string();
        if self.forbidden_symbols.contains(&name)
            || name.starts_with("CLONE_")
            || name.starts_with("LINUX_")
            || name.starts_with("SYS_")
            || name == "carrick_abi"
            || name == "carrick_el1"
        {
            let span = ident.span();
            let start = span.start();
            self.violations.push(SourceViolation {
                substrate_crate: self.substrate_crate.to_string(),
                file_path: self.file_path.to_path_buf(),
                line: start.line,
                column: start.column,
                symbol_or_literal: name,
                reason: "forbidden Linux personality symbol in production substrate source"
                    .to_string(),
            });
        }
    }

    fn check_lit_int(&mut self, lit: &syn::LitInt, is_negative_context: bool) {
        if self.is_in_test_context() {
            return;
        }
        let digits = lit.base10_digits();
        if digits == "110" && is_negative_context {
            let span = lit.span();
            let start = span.start();
            self.violations.push(SourceViolation {
                substrate_crate: self.substrate_crate.to_string(),
                file_path: self.file_path.to_path_buf(),
                line: start.line,
                column: start.column,
                symbol_or_literal: "-110".to_string(),
                reason: "hard-coded Linux errno literal (-110 / ETIMEDOUT) in production substrate source"
                    .to_string(),
            });
        }
    }

    fn scan_token_stream(
        &mut self,
        tokens: &proc_macro2::TokenStream,
        macro_name: &str,
        span: proc_macro2::Span,
    ) {
        if self.is_in_test_context() {
            return;
        }

        let token_vec: Vec<proc_macro2::TokenTree> = tokens.clone().into_iter().collect();
        let mut prev_is_minus = false;

        for tt in token_vec {
            match tt {
                proc_macro2::TokenTree::Group(g) => {
                    self.scan_token_stream(&g.stream(), macro_name, g.span());
                    prev_is_minus = false;
                }
                proc_macro2::TokenTree::Punct(p) => {
                    prev_is_minus = p.as_char() == '-';
                }
                proc_macro2::TokenTree::Literal(lit) => {
                    let lit_str = lit.to_string();
                    let is_110 = lit_str == "110"
                        || lit_str.starts_with("110_")
                        || lit_str == "-110"
                        || lit_str.starts_with("-110_");
                    if is_110 && (prev_is_minus || lit_str.starts_with('-')) {
                        let start = span.start();
                        self.violations.push(SourceViolation {
                            substrate_crate: self.substrate_crate.to_string(),
                            file_path: self.file_path.to_path_buf(),
                            line: start.line,
                            column: start.column,
                            symbol_or_literal: format!("-{} inside {}", lit_str, macro_name),
                            reason: "forbidden literal inside macro definition/invocation"
                                .to_string(),
                        });
                    }
                    prev_is_minus = false;
                }
                proc_macro2::TokenTree::Ident(ident) => {
                    let name = ident.to_string();
                    if self.forbidden_symbols.contains(&name)
                        || name.starts_with("CLONE_")
                        || name.starts_with("LINUX_")
                        || name.starts_with("SYS_")
                        || name == "carrick_abi"
                        || name == "carrick_el1"
                    {
                        let start = ident.span().start();
                        self.violations.push(SourceViolation {
                            substrate_crate: self.substrate_crate.to_string(),
                            file_path: self.file_path.to_path_buf(),
                            line: start.line,
                            column: start.column,
                            symbol_or_literal: format!("{} inside {}", name, macro_name),
                            reason:
                                "forbidden personality symbol inside macro definition/invocation"
                                    .to_string(),
                        });
                    }
                    prev_is_minus = false;
                }
            }
        }
    }
}

impl<'ast, 'a> Visit<'ast> for SourceCheckerVisitor<'a> {
    fn visit_visibility(&mut self, _: &'ast syn::Visibility) {}

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        self.check_el1_use(&node.tree, &mut Vec::new());
        syn::visit::visit_item_use(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        use syn::spanned::Spanned;
        self.check_el1_path(
            &node
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>(),
            node.span(),
        );
        syn::visit::visit_path(self, node);
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        let attrs = match item {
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
            _ => &[][..],
        };

        let is_test = has_test_attr(attrs);
        if is_test {
            self.test_depth += 1;
        }

        // For modules, record out-of-line module declarations
        if let syn::Item::Mod(m) = item
            && m.content.is_none()
        {
            let mut custom_path = None;
            for attr in &m.attrs {
                if attr.path().is_ident("path")
                    && let syn::Meta::NameValue(nv) = &attr.meta
                    && let syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(s),
                        ..
                    }) = &nv.value
                {
                    custom_path = Some(s.value());
                }
            }

            self.out_of_line_modules.push(OutOfLineModule {
                name: m.ident.to_string(),
                custom_path,
                is_test_only: self.is_in_test_context() || is_test,
            });
        }

        syn::visit::visit_item(self, item);

        if is_test {
            self.test_depth -= 1;
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let path_str = node
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        let tokens = node.tokens.clone();
        self.scan_token_stream(&tokens, &path_str, node.span());
        syn::visit::visit_macro(self, node);
    }

    fn visit_ident(&mut self, node: &'ast syn::Ident) {
        self.check_span_for_symbol(node);
        syn::visit::visit_ident(self, node);
    }

    fn visit_expr_unary(&mut self, node: &'ast syn::ExprUnary) {
        if let syn::UnOp::Neg(_) = node.op
            && let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Int(lit_int),
                ..
            }) = &*node.expr
        {
            self.check_lit_int(lit_int, true);
        }
        syn::visit::visit_expr_unary(self, node);
    }

    fn visit_lit_int(&mut self, node: &'ast syn::LitInt) {
        let digits = node.base10_digits();
        if digits == "-110" {
            self.check_lit_int(node, true);
        }
        syn::visit::visit_lit_int(self, node);
    }
}

// ---------------------------------------------------------------------------
// Tests and Fixture Verification
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carrier_root_exit_has_no_linux_wait_lowering() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        check_carrier_root_exit_transport(&repo).unwrap();
    }

    #[test]
    fn carrier_root_exit_guard_rejects_import_aliases_and_lowering() {
        for source in [
            "use carrick_personality_linux as policy;",
            "use policy::LinuxWaitStatus as Status;",
            "fn exit() { Status::from_termination_status(status); }",
            "macro_rules! exit { () => { LinuxWaitStatus::from_termination_status(status) }; }",
        ] {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path().join("crates/carrick-x86-carrier/src");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("entry.rs"), source).unwrap();
            assert!(matches!(
                check_carrier_root_exit_transport(temp.path()),
                Err(BoundaryError::Violations { .. })
            ));
        }
    }

    fn root_glob(tree: &syn::UseTree) -> bool {
        match tree {
            syn::UseTree::Glob(_) => true,
            syn::UseTree::Group(group) => group.items.iter().any(root_glob),
            _ => false,
        }
    }
    fn core_root_glob(tree: &syn::UseTree) -> bool {
        match tree {
            syn::UseTree::Path(root) if root.ident == "carrick_core_abi" => root_glob(&root.tree),
            syn::UseTree::Group(group) => group.items.iter().any(core_root_glob),
            _ => false,
        }
    }

    #[test]
    fn executable_publication_has_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source =
            fs::read_to_string(repo.join("crates/carrick-core-abi/src/executable_publication.rs"))
                .expect("executable publication must be owned by core-abi");
        let items = syn::parse_file(&source).unwrap();
        for name in ["PortalExecutablePublication", "PortalExecutableSlot"] {
            assert_eq!(
                items
                    .items
                    .iter()
                    .filter(|item| matches!(item, syn::Item::Struct(item) if item.ident == name))
                    .count(),
                1
            );
        }
        assert!(
            !repo
                .join("crates/carrick-el1-abi/src/mm_portal_executable.rs")
                .exists()
        );
        let old = fs::read_to_string(repo.join("crates/carrick-el1-abi/src/lib.rs")).unwrap();
        assert!(
            !old.contains("mm_portal_executable"),
            "no old module facade"
        );
        fn moved_export(tree: &syn::UseTree) -> bool {
            match tree {
                syn::UseTree::Name(item) => matches!(
                    item.ident.to_string().as_str(),
                    "PortalExecutablePublication" | "PortalExecutableSlot"
                ),
                syn::UseTree::Rename(item) => matches!(
                    item.ident.to_string().as_str(),
                    "PortalExecutablePublication" | "PortalExecutableSlot"
                ),
                syn::UseTree::Path(item) => moved_export(&item.tree),
                syn::UseTree::Group(group) => group.items.iter().any(moved_export),
                syn::UseTree::Glob(_) => false,
            }
        }
        assert!(
            syn::parse_file(&old).unwrap().items.iter().all(|item| {
                let syn::Item::Use(item) = item else {
                    return true;
                };
                !matches!(item.vis, syn::Visibility::Public(_))
                    || (!core_root_glob(&item.tree) && !moved_export(&item.tree))
            }),
            "no named old-owner facade"
        );
    }

    #[test]
    fn prepare_table_stock_has_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source = fs::read_to_string(repo.join("crates/carrick-core-abi/src/prepare_stock.rs"))
            .expect("prepare table stock must be owned by core-abi");
        let items = syn::parse_file(&source).unwrap();
        assert_eq!(
            items.items.iter().filter(|item| matches!(item, syn::Item::Struct(item) if item.ident == "X86PrepareTableSpan")).count(),
            1
        );
        let boot =
            fs::read_to_string(repo.join("crates/carrick-core-abi/src/initial_boot.rs")).unwrap();
        let items = syn::parse_file(&boot).unwrap();
        for name in [
            "X86_CPL0_INITIAL_EXTENT_VA",
            "X86_CPL0_INITIAL_EXTENT_GPA",
            "X86_CPL0_INITIAL_EXTENT_MAX_SIZE",
        ] {
            assert_eq!(
                items
                    .items
                    .iter()
                    .filter(|item| matches!(item, syn::Item::Const(item) if item.ident == name))
                    .count(),
                1
            );
        }
        assert!(
            !repo
                .join("crates/carrick-el1-abi/src/x86_prepare_stock.rs")
                .exists()
        );
        let old = fs::read_to_string(repo.join("crates/carrick-el1-abi/src/lib.rs")).unwrap();
        assert!(!old.contains("X86PrepareTableSpan"), "no old-owner facade");
        assert!(!old.contains("pub const X86_CPL0_INITIAL_EXTENT_"));
        let items = syn::parse_file(&old).unwrap();
        assert!(
            items.items.iter().all(|item| {
                let syn::Item::Use(item) = item else {
                    return true;
                };
                !core_root_glob(&item.tree)
            }),
            "a wildcard export retains the moved stock and extent facade"
        );
    }

    #[test]
    fn initial_boot_transport_has_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source = fs::read_to_string(repo.join("crates/carrick-core-abi/src/initial_boot.rs"))
            .expect("initial boot transport must be owned by core-abi");
        let items = syn::parse_file(&source).unwrap();
        for name in [
            "X86InitialBootHeader",
            "X86InitialBootRequest",
            "X86InitialBootRegion",
            "X86InitialBootString",
            "X86InitialBootGrant",
        ] {
            assert_eq!(
                items
                    .items
                    .iter()
                    .filter(|item| matches!(item, syn::Item::Struct(item) if item.ident == name))
                    .count(),
                1,
                "one neutral definition required for {name}"
            );
        }
        assert!(
            !repo
                .join("crates/carrick-el1-abi/src/x86_initial_boot.rs")
                .exists()
        );
        let old = fs::read_to_string(repo.join("crates/carrick-el1-abi/src/lib.rs")).unwrap();
        assert!(!old.contains("mod x86_initial_boot"));
        assert!(!old.contains("X86InitialBoot"), "no old-owner facade");
    }

    /// A compile witness using only the public neutral personality surface.
    /// This personality has no process groups, sessions or Linux wait classes.
    #[test]
    fn personality_without_process_groups_compiles() {
        use carrick_personality_api::{
            Personality, TaskKey, TaskRusage, TaskSerial, TerminationStatus, ThreadPointerRegister,
        };
        struct Ungrouped;
        impl Personality for Ungrouped {
            fn name(&self) -> &'static str {
                "ungrouped"
            }
            fn thread_pointer_register(&self) -> ThreadPointerRegister {
                ThreadPointerRegister::FS
            }
            fn thread_pointer_register_for_task(&self, _: TaskKey) -> ThreadPointerRegister {
                self.thread_pointer_register()
            }
        }
        fn accepts_personality(
            _: &dyn Personality,
            _: Option<TaskKey>,
            _: Option<TaskSerial>,
            _: TaskRusage,
            status: TerminationStatus,
        ) -> u32 {
            status.code()
        }
        assert_eq!(
            accepts_personality(
                &Ungrouped,
                None,
                None,
                TaskRusage::default(),
                TerminationStatus::exited(0xdeadbeef)
            ),
            0xdeadbeef
        );
    }

    #[test]
    fn credential_ids_have_one_linux_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let linux =
            fs::read_to_string(repo.join("crates/carrick-personality-linux/src/identity.rs"))
                .unwrap();
        let neutral =
            fs::read_to_string(repo.join("crates/carrick-sched-core/src/process.rs")).unwrap();
        for name in ["TaskUid", "TaskGid"] {
            let declaration = format!("pub struct {name}(");
            assert!(linux.contains(&declaration), "Linux must own {name}");
            assert!(
                !neutral.contains(&declaration),
                "neutral owner must release {name}"
            );
        }
    }

    #[test]
    fn personality_api_has_only_neutral_process_exports() {
        fn quote_use_tree(tree: &syn::UseTree) -> String {
            match tree {
                syn::UseTree::Path(path) => {
                    format!("{} {}", path.ident, quote_use_tree(&path.tree))
                }
                syn::UseTree::Name(name) => name.ident.to_string(),
                syn::UseTree::Rename(name) => format!("{} {}", name.ident, name.rename),
                syn::UseTree::Glob(_) => panic!("wildcard exports conceal personality ownership"),
                syn::UseTree::Group(group) => group
                    .items
                    .iter()
                    .map(quote_use_tree)
                    .collect::<Vec<_>>()
                    .join(" "),
            }
        }
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source =
            fs::read_to_string(repo.join("crates/carrick-personality-api/src/lib.rs")).unwrap();
        let items = syn::parse_file(&source).unwrap();
        for item in items.items {
            if let syn::Item::Use(item) = item {
                let tree = quote_use_tree(&item.tree);
                for forbidden in [
                    "TaskId",
                    "ProcessGroupId",
                    "SessionId",
                    "TaskIdentity",
                    "TaskLifecycle",
                    "TerminationKind",
                    "WaitChildClass",
                    "WaitMode",
                    "WaitTarget",
                    "Zombie",
                ] {
                    assert!(
                        !tree
                            .split(|c: char| !c.is_alphanumeric() && c != '_')
                            .any(|name| name == forbidden),
                        "personality API exposes {forbidden}"
                    );
                }
            }
        }
    }

    #[test]
    fn terminal_run_transport_has_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source =
            fs::read_to_string(repo.join("crates/carrick-core-abi/src/native_run_failure.rs"))
                .expect("terminal run transport must be owned by core-abi");
        let items = syn::parse_file(&source).unwrap();
        for name in [
            "NativeRunFailureReason",
            "NativeRunFailureCause",
            "NativeRunFailure",
            "NativeRunFailureConsumer",
        ] {
            let count = items
                .items
                .iter()
                .filter(|item| match item {
                    syn::Item::Struct(item) => item.ident == name,
                    syn::Item::Enum(item) => item.ident == name,
                    _ => false,
                })
                .count();
            assert_eq!(count, 1, "one neutral definition required for {name}");
        }
        for old in [
            "crates/carrick-el1-abi/src/native_run_failure.rs",
            "crates/carrick-personality-linux/src/native_run_failure.rs",
        ] {
            assert!(
                !repo.join(old).exists(),
                "old transport owner must be removed: {old}"
            );
        }
        assert!(DEFAULT_SUBSTRATE_ALLOWLIST.contains(&"carrick-core-abi"));
        let api =
            fs::read_to_string(repo.join("crates/carrick-personality-api/src/lib.rs")).unwrap();
        assert!(
            api.contains("NativeRunFailureReason"),
            "personality API must expose the neutral lifecycle reason"
        );
    }

    #[test]
    fn mm_transfer_records_have_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let neutral = repo.join("crates/carrick-core-abi/src/mm/transfer.rs");
        let source = fs::read_to_string(&neutral)
            .expect("MM transport must move into core-abi before either ISA consumes it");
        let items = syn::parse_file(&source).unwrap();
        for name in [
            "El1MmHandle",
            "PortalTransferRequest",
            "PortalPreparedPermit",
            "PortalTransferSlot",
            "PortalTransferService",
        ] {
            assert_eq!(
                items
                    .items
                    .iter()
                    .filter(|item| matches!(item,
                syn::Item::Struct(record) if record.ident == name))
                    .count(),
                1,
                "neutral ABI must own {name} exactly once"
            );
            let old =
                fs::read_to_string(repo.join("crates/carrick-el1-abi/src/mm_portal.rs")).unwrap();
            assert!(
                !old.contains(&format!("pub struct {name} {{")),
                "ARM transport must not retain displaced {name}"
            );
        }
        let old_owner =
            fs::read_to_string(repo.join("crates/carrick-el1-linux/src/mm_portal/production.rs"))
                .unwrap();
        assert!(
            !old_owner.contains("pub struct TransferContinuation"),
            "the old portal must not retain a displaced transfer cursor"
        );
        let manifest = fs::read_to_string(repo.join("crates/carrick-core-abi/Cargo.toml")).unwrap();
        assert!(!manifest.contains("carrick-el1-abi"));
        assert!(!source.contains("TrapFrame"));
    }

    #[test]
    fn mm_prepared_custody_and_linux_policy_have_one_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for removed in [
            "crates/carrick-el1/src/personality/reservations/prepared.rs",
            "crates/carrick-el1-linux/src/reservations/prepared.rs",
        ] {
            assert!(
                !repo.join(removed).exists(),
                "the old ARM prepared-copy owner must stay removed: {removed}"
            );
        }
        let old =
            fs::read_to_string(repo.join("crates/carrick-el1/src/memory/reservations.rs")).unwrap();
        assert!(
            !old.contains("pub struct ClaimedPreparedCopy"),
            "prepared-copy claim custody must move out of the ARM personality"
        );
        assert!(
            !old.contains("struct Node {"),
            "the original node store must use neutral records"
        );
        let neutral =
            fs::read_to_string(repo.join("crates/carrick-core/src/mm/reservation/prepared.rs"))
                .unwrap();
        assert!(neutral.contains("pub struct ClaimedPreparedCopy"));
        assert!(!neutral.contains("carrick_el1"));
        let policy =
            fs::read_to_string(repo.join("crates/carrick-personality-linux/src/mm.rs")).unwrap();
        assert!(policy.contains("impl carrick_core_abi::ReservationPolicy"));
        let neutral_abi =
            fs::read_to_string(repo.join("crates/carrick-core-abi/src/mm/reservation.rs")).unwrap();
        for item in syn::parse_file(&neutral_abi).unwrap().items {
            if let syn::Item::Struct(record) = &item
                && record.ident == "Layout"
            {
                for field in &record.fields {
                    assert!(
                        !matches!(
                            field.ident.as_ref().unwrap().to_string().as_str(),
                            "brk"
                                | "address_limit"
                                | "data_limit"
                                | "external_address_bytes"
                                | "external_data_bytes"
                        ),
                        "Linux state belongs to the selected client's opaque payload"
                    );
                }
            }
            if let syn::Item::Impl(implementation) = item {
                for item in implementation.items {
                    if let syn::ImplItem::Fn(method) = item {
                        assert!(
                            method.sig.ident != "root_editable"
                                && method.sig.ident != "charges_data",
                            "the neutral ABI may declare policy hooks, but must not interpret Linux ownership or limits"
                        );
                    }
                }
            }
        }
        let owner = fs::read_to_string(repo.join("crates/carrick-core/src/mm/reservation/root.rs"))
            .unwrap();
        let production = owner.split("#[cfg(test)]\nmod tests").next().unwrap();
        assert!(!production.contains("ReservationNodeFlags::DONTFORK"));
        assert!(!production.contains("ReservationNodeFlags::WIPEONFORK"));
        let owner = syn::parse_file(&owner).unwrap();
        for item in owner.items {
            if let syn::Item::Impl(implementation) = item {
                for item in implementation.items {
                    if let syn::ImplItem::Fn(method) = item
                        && matches!(
                            method.sig.ident.to_string().as_str(),
                            "place" | "mmap" | "mremap" | "brk"
                        )
                    {
                        assert_eq!(
                            method.block.stmts.len(),
                            1,
                            "Linux {} decisions must move to the selected client policy",
                            method.sig.ident
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn neutral_mm_crates_are_subject_to_the_personality_boundary() {
        for name in [
            "carrick-core",
            "carrick-core-abi",
            "carrick-guest-arch",
            "carrick-personality-api",
        ] {
            assert!(
                DEFAULT_SUBSTRATE_ALLOWLIST.contains(&name),
                "{name} must be audited"
            );
        }
        assert!(FORBIDDEN_PERSONALITY_CRATES.contains(&"carrick-personality-linux"));
        assert!(FORBIDDEN_PERSONALITY_CRATES.contains(&"carrick-syscall-abi"));
    }

    #[test]
    fn mm_reservation_root_storage_and_admission_have_one_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let old =
            fs::read_to_string(repo.join("crates/carrick-el1/src/memory/reservations.rs")).unwrap();
        assert!(
            !old.contains("pub struct SharedReservations"),
            "the physical owner table must move, not be wrapped"
        );
        assert!(
            !old.contains("fn lock_using"),
            "root admission must have one neutral implementation"
        );
        let owner = fs::read_to_string(repo.join("crates/carrick-core/src/mm/reservation/root.rs"))
            .unwrap();
        assert!(owner.contains("pub struct SharedReservations"));
        assert!(owner.contains("fn lock_using"));
        let production = owner.split("#[cfg(test)]\nmod tests").next().unwrap();
        assert!(!production.contains("carrick_el1"));
    }

    #[test]
    fn mm_selection_and_service_transaction_have_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let old =
            fs::read_to_string(repo.join("crates/carrick-el1-linux/src/mm_portal/production.rs"))
                .unwrap();
        for body in [
            "pub struct MmPortal",
            "pub fn select<",
            "pub fn revalidate<",
            "fn settle_prepared_service<",
        ] {
            assert!(
                !old.contains(body),
                "move the original {body} body; do not retain an ARM owner"
            );
        }
        let owner =
            fs::read_to_string(repo.join("crates/carrick-core/src/mm/transaction/owner.rs"))
                .unwrap();
        assert!(owner.contains("pub struct MmPortal"));
        assert!(owner.contains("pub fn select<"));
        assert!(owner.contains("pub fn revalidate<"));
        assert!(!owner.contains("carrick_el1"));
        assert!(!owner.contains("TrapFrame"));
        let records =
            fs::read_to_string(repo.join("crates/carrick-core-abi/src/mm/residency.rs")).unwrap();
        assert!(records.contains("pub struct FrameGrantResidencyTable"));
        let old_records =
            fs::read_to_string(repo.join("crates/carrick-el1-abi/src/lib.rs")).unwrap();
        assert!(!old_records.contains("pub struct FrameGrantResidencyTable"));
        let old_tests =
            fs::read_to_string(repo.join("crates/carrick-el1-linux/src/mm_portal/tests.rs"))
                .unwrap();
        for witness in [
            "transfer_revalidates_exact_mm_before_copy",
            "prepared_copy_commit_and_cancel_never_acquire_held_root_or_editor",
        ] {
            assert!(
                !old_tests.contains(&format!("fn {witness}(")),
                "move {witness} assertions with their owner"
            );
        }
    }

    use serde_json::{Value, json};

    struct Fixture {
        root: tempfile::TempDir,
        metadata: Value,
    }
    impl Fixture {
        fn new(path: &str, code: &str) -> Self {
            Self::new_for_crate("carrick-sched-core", path, code)
        }
        fn new_for_crate(crate_name: &str, path: &str, code: &str) -> Self {
            let root = tempfile::tempdir().unwrap();
            let dir = root.path().join("crates").join(crate_name);
            let source = dir.join(path);
            fs::create_dir_all(source.parent().unwrap()).unwrap();
            fs::write(&source, code).unwrap();
            fs::write(
                dir.join("Cargo.toml"),
                format!("[package]\nname='{crate_name}'\nversion='0.1.0'\n"),
            )
            .unwrap();
            let metadata = json!({
                "workspace_root": root.path(),
                "packages": [{"id": crate_name, "name": crate_name, "version": "0.1.0",
                    "manifest_path": dir.join("Cargo.toml"),
                    "targets": [{"kind": ["lib"], "src_path": source}], "dependencies": []}],
                "resolve": {"nodes": [{"id": crate_name, "deps": []}]}
            });
            Self { root, metadata }
        }
        fn check(&self) -> Result<Vec<CrateAuditReport>, BoundaryError> {
            self.check_for_crate("carrick-sched-core")
        }
        fn check_for_crate(
            &self,
            crate_name: &str,
        ) -> Result<Vec<CrateAuditReport>, BoundaryError> {
            check_substrate_boundary(
                self.root.path(),
                &BoundaryConfig {
                    metadata_json: Some(self.metadata.to_string()),
                    substrate_allowlist: vec![crate_name.to_string()],
                    ..Default::default()
                },
            )
        }
        fn package(&mut self, id: &str, name: &str) {
            self.metadata["packages"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "id":id,"name":name,"version":"0.1.0","dependencies":[],"targets":[]
                }));
            self.metadata["resolve"]["nodes"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id":id,"deps":[]}));
        }
        fn edge(
            &mut self,
            from: usize,
            to: &str,
            alias: &str,
            kind: Option<&str>,
            target: Option<&str>,
        ) {
            self.metadata["resolve"]["nodes"][from]["deps"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "name":alias,"pkg":to,"dep_kinds":[{"kind":kind,"target":target}]
                }));
        }
    }

    #[test]
    fn personality_api_substrate_boundary_rejects_syscall_abi_mutant() {
        let mut f = Fixture::new_for_crate(
            "carrick-personality-api",
            "src/lib.rs",
            "pub fn neutral() {}\n",
        );
        f.package("syscall_abi", "carrick-syscall-abi");
        f.edge(0, "syscall_abi", "carrick_syscall_abi", None, None);
        f.metadata["packages"][0]["dependencies"] =
            json!([{"name": "carrick-syscall-abi", "optional": false}]);
        let err = f.check_for_crate("carrick-personality-api").unwrap_err();
        match err {
            BoundaryError::Violations { count, report } => {
                assert!(count >= 1);
                assert!(
                    report.contains("crate `carrick-personality-api` reaches forbidden personality crate `carrick-syscall-abi`"),
                    "unexpected report: {report}"
                );
            }
            other => panic!("expected boundary violation for syscall-abi mutant, got: {other:?}"),
        }
    }

    #[test]
    fn guest_arch_substrate_boundary_rejects_syscall_abi_mutant() {
        let mut f =
            Fixture::new_for_crate("carrick-guest-arch", "src/lib.rs", "pub fn neutral() {}\n");
        f.package("syscall_abi", "carrick-syscall-abi");
        f.edge(0, "syscall_abi", "carrick_syscall_abi", None, None);
        f.metadata["packages"][0]["dependencies"] =
            json!([{"name": "carrick-syscall-abi", "optional": false}]);
        let err = f.check_for_crate("carrick-guest-arch").unwrap_err();
        match err {
            BoundaryError::Violations { count, report } => {
                assert!(count >= 1);
                assert!(
                    report.contains("crate `carrick-guest-arch` reaches forbidden personality crate `carrick-syscall-abi`"),
                    "unexpected report: {report}"
                );
            }
            other => panic!("expected boundary violation for syscall-abi mutant, got: {other:?}"),
        }
    }

    #[test]
    fn declared_hyphenated_dependency_matches_cargo_rust_name() {
        let mut f = Fixture::new("src/lib.rs", "pub fn value() {}");
        f.package("bridge", "neutral-bridge");
        f.edge(0, "bridge", "neutral_bridge", None, None);
        f.metadata["packages"][0]["dependencies"] =
            json!([{"name":"neutral-bridge", "optional":false}]);
        assert!(f.check().is_ok());
    }

    #[test]
    fn neutral_execution_roots_reject_linux_object_cores_transitively() {
        for root in ["carrick-core-abi", "carrick-personality-api"] {
            for name in [
                "carrick-fd-core",
                "carrick-pipe-core",
                "carrick-inotify-core",
            ] {
                let mut f = Fixture::new_for_crate(root, "src/lib.rs", "");
                f.package("bridge", "neutral-bridge");
                f.package("object", name);
                f.edge(0, "bridge", "neutral_bridge", None, None);
                f.edge(1, "object", "renamed_object", None, None);
                assert!(
                    matches!(
                        f.check_for_crate(root),
                        Err(BoundaryError::Violations { .. })
                    ),
                    "{root} reached {name}"
                );
            }
        }
    }

    #[test]
    fn el1_module_audit_is_fail_closed_and_scans_orphans() {
        let f = Fixture::new("src/substrate/mod.rs", "pub fn neutral() {}");
        let dir = f.root.path().join("crates/carrick-sched-core");
        let mut report = CrateAuditReport::default();
        assert!(audit_el1_modules(&dir, &BTreeSet::new(), &mut report).is_err());
        fs::write(dir.join("src/alloc.rs"), "").unwrap();
        fs::write(dir.join("src/lock.rs"), "").unwrap();
        fs::write(dir.join("src/orphan.rs"), "use carrick_abi::LinuxErrno;").unwrap();
        let mut report = CrateAuditReport::default();
        audit_el1_modules(&dir, &BTreeSet::new(), &mut report).unwrap();
        assert!(!report.source_violations.is_empty());
    }

    #[test]
    fn el1_isa_leaf_is_neutral_but_cannot_import_personality() {
        let fixture = Fixture::new("src/isa/native.rs", "use super::ArchError;");
        let path = fixture
            .root
            .path()
            .join("crates/carrick-sched-core/src/isa/native.rs");
        let mut report = CrateAuditReport::default();
        audit_source_file_tree(
            "carrick-el1",
            &path,
            0,
            &BTreeSet::new(),
            &mut BTreeSet::new(),
            &mut report,
        )
        .unwrap();
        assert!(report.source_violations.is_empty());

        fs::write(&path, "use crate::personality::sched;").unwrap();
        let mut report = CrateAuditReport::default();
        audit_source_file_tree(
            "carrick-el1",
            &path,
            0,
            &BTreeSet::new(),
            &mut BTreeSet::new(),
            &mut report,
        )
        .unwrap();
        assert!(!report.source_violations.is_empty());
    }

    #[test]
    fn el1_substrate_rejects_personality_imports_and_root_facades() {
        for code in [
            "use crate::personality::sched as linux;",
            "use carrick_personality_linux::mm::LinuxReservationPolicy;",
            "use crate::file::read_with;",
            "use crate::*;",
            "use super::super::sched::Sched;",
        ] {
            let fixture = Fixture::new("src/substrate/core.rs", code);
            let dir = fixture.root.path().join("crates/carrick-sched-core");
            let mut report = CrateAuditReport::default();
            audit_source_file_tree(
                "carrick-el1",
                &dir.join("src/substrate/core.rs"),
                0,
                &BTreeSet::new(),
                &mut BTreeSet::new(),
                &mut report,
            )
            .unwrap();
            assert!(!report.source_violations.is_empty(), "accepted {code}");
        }
    }

    #[test]
    fn policy_payloads_are_rejected_in_core() {
        for code in [
            "pub const CLONE_VM:u64=0x100;",
            "pub trait Hook { fn clone_flags(&self)->u64; }",
            "pub struct Opaque { pub blocked_mask:u64 }",
            "pub struct Opaque { pub eventfd_flags:u32, pub epoll_events:u32 }",
            "pub const SIG_SETMASK:u64=2;",
            "pub const EFAULT:i64=14;",
            "pub const FD_CLOEXEC:u32=1;",
            "pub const EFD_SEMAPHORE:u32=1;",
            "pub const EPOLLET:u32=1<<31;",
            "macro_rules! clone_policy { () => { CLONE_THREAD }; }",
        ] {
            let f = Fixture::new("src/lib.rs", code);
            assert!(
                matches!(f.check(), Err(BoundaryError::Violations { .. })),
                "accepted {code}"
            );
        }
    }

    #[test]
    fn test_positive_fixture_substrate_passes() {
        let f = Fixture::new("src/lib.rs", "pub fn value(x:u64)->u64 { x }");
        let r = f.check().unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].scanned_source_files.len(), 1);
    }
    #[test]
    fn test_negative_custom_lib_path_rejected() {
        let f = Fixture::new("kernel.rs", "pub const RESULT:i64=-110;");
        assert!(matches!(f.check(), Err(BoundaryError::Violations { .. })));
    }
    #[test]
    fn test_negative_optional_transitive_dependency_rejected() {
        let mut f = Fixture::new("src/lib.rs", "pub fn value() {}");
        f.package("bridge", "bridge");
        f.package("abi", "carrick-abi");
        f.metadata["packages"][0]["dependencies"] = json!([{"name":"bridge","optional":true}]);
        f.edge(0, "bridge", "bridge", None, None);
        f.edge(1, "abi", "carrick_abi", None, None);
        assert!(matches!(f.check(), Err(BoundaryError::Violations { .. })));
    }
    #[test]
    fn test_negative_unresolved_registry_dependency_rejected() {
        let mut f = Fixture::new("src/lib.rs", "pub fn value() {}");
        f.metadata["packages"][0]["dependencies"] =
            json!([{"name":"unknown_bridge","optional":false}]);
        assert!(matches!(
            f.check(),
            Err(BoundaryError::UnresolvedDependencyGraph { .. })
        ));
    }
    #[test]
    fn test_negative_missing_allowlisted_crate_rejected() {
        let mut f = Fixture::new("src/lib.rs", "pub fn value() {}");
        f.metadata["packages"] = json!([]);
        assert!(matches!(f.check(), Err(BoundaryError::MissingCrate { .. })));
    }
    #[test]
    fn test_negative_no_scanned_source_files_rejected() {
        let f = Fixture::new("src/lib.rs", "pub fn value() {}");
        fs::remove_dir_all(f.root.path().join("crates/carrick-sched-core")).unwrap();
        assert!(f.check().is_err());
    }
    #[test]
    fn test_metadata_from_another_workspace_rejected() {
        let mut f = Fixture::new("src/lib.rs", "pub fn value() {}");
        f.metadata["workspace_root"] = json!(f.root.path().join("another-checkout"));
        assert!(
            f.check().is_err(),
            "metadata must belong to the selected workspace"
        );
    }
    #[test]
    fn test_negative_missing_target_cannot_fall_back_to_other_source() {
        let mut f = Fixture::new("src/lib.rs", "pub fn value() {}");
        f.metadata["packages"][0]["targets"][0]["src_path"] =
            json!(f.root.path().join("missing.rs"));
        assert!(
            f.check().is_err(),
            "a missing production target must not be replaced by src/lib.rs"
        );
    }
    #[test]
    fn test_negative_direct_dependency_rejected() {
        let mut f = Fixture::new("src/lib.rs", "pub fn value() {}");
        f.package("abi", "carrick-abi");
        f.edge(0, "abi", "carrick_abi", None, None);
        assert!(matches!(f.check(), Err(BoundaryError::Violations { .. })));
    }
    #[test]
    fn test_negative_direct_host_dependency_rejected() {
        let mut f = Fixture::new("src/lib.rs", "pub fn value() {}");
        f.package("host", "carrick-host");
        f.edge(0, "host", "carrick_host", None, None);
        let err = f.check().unwrap_err();
        match err {
            BoundaryError::Violations { report, count } => {
                assert_eq!(count, 1);
                assert!(
                    report.contains("reaches forbidden host crate `carrick-host`"),
                    "unexpected report: {report}"
                );
            }
            other => panic!("expected BoundaryError::Violations, got {other:?}"),
        }
    }
    #[test]
    fn test_negative_renamed_alias_dependency_rejected() {
        let mut f = Fixture::new("src/lib.rs", "pub fn value() {}");
        f.package("abi", "carrick-abi");
        f.edge(0, "abi", "renamed", None, None);
        assert!(matches!(f.check(), Err(BoundaryError::Violations { .. })));
    }
    #[test]
    fn test_negative_target_conditioned_build_dependency_rejected() {
        let mut f = Fixture::new("src/lib.rs", "pub fn value() {}");
        f.package("abi", "carrick-abi");
        f.edge(
            0,
            "abi",
            "carrick_abi",
            Some("build"),
            Some("cfg(target_os = \"linux\")"),
        );
        assert!(matches!(f.check(), Err(BoundaryError::Violations { .. })));
    }
    #[test]
    fn test_positive_dev_only_dependency_allowed() {
        let mut f = Fixture::new("src/lib.rs", "pub fn value() {}");
        f.package("abi", "carrick-abi");
        f.edge(0, "abi", "carrick_abi", Some("dev"), None);
        let r = f.check().unwrap();
        assert!(r[0].shipped_dependency_closure.is_empty());
        assert_eq!(r[0].dev_dependencies_scope, vec!["carrick-abi"]);
    }
    #[test]
    fn test_negative_missing_transitive_node_rejected() {
        let mut f = Fixture::new("src/lib.rs", "pub fn value() {}");
        f.package("bridge", "bridge");
        f.edge(0, "bridge", "bridge", None, None);
        f.metadata["resolve"]["nodes"].as_array_mut().unwrap().pop();
        assert!(matches!(
            f.check(),
            Err(BoundaryError::UnresolvedDependencyGraph { .. })
        ));
    }
    #[test]
    fn test_inherited_test_module_and_production_filename() {
        let f = Fixture::new("src/lib.rs", "#[cfg(test)] mod checks;");
        let d = f.root.path().join("crates/carrick-sched-core/src");
        fs::write(d.join("checks.rs"), "pub const RESULT:i64=-110;").unwrap();
        assert!(f.check().is_ok());
        fs::write(d.join("lib.rs"), "mod checks;").unwrap();
        assert!(matches!(f.check(), Err(BoundaryError::Violations { .. })));
    }
    #[test]
    fn test_negative_cfg_not_test_rejected() {
        let code = r#"
            #[cfg(not(test))]
            pub const FORBIDDEN: i64 = -110;
        "#;
        let mut visitor = make_test_visitor(code);
        let parsed = syn::parse_file(code).unwrap();
        visitor.visit_file(&parsed);
        assert_eq!(visitor.violations.len(), 1);
        assert_eq!(visitor.violations[0].symbol_or_literal, "-110");
    }

    #[test]
    fn test_negative_cfg_any_test_and_prod_feature_rejected() {
        let code = r#"
            #[cfg(any(test, feature = "prod"))]
            pub const FORBIDDEN: i64 = -110;
        "#;
        let mut visitor = make_test_visitor(code);
        let parsed = syn::parse_file(code).unwrap();
        visitor.visit_file(&parsed);
        assert_eq!(visitor.violations.len(), 1);
        assert_eq!(visitor.violations[0].symbol_or_literal, "-110");
    }

    #[test]
    fn test_negative_cfg_feature_containing_test_word_rejected() {
        let code = r#"
            #[cfg(feature = "attestation-test")]
            pub const FORBIDDEN: i64 = -110;
        "#;
        let mut visitor = make_test_visitor(code);
        let parsed = syn::parse_file(code).unwrap();
        visitor.visit_file(&parsed);
        assert_eq!(visitor.violations.len(), 1);
        assert_eq!(visitor.violations[0].symbol_or_literal, "-110");
    }

    #[test]
    fn test_positive_cfg_all_test_and_foo_allowed() {
        let code = r#"
            #[cfg(all(test, feature = "foo"))]
            pub const FORBIDDEN: i64 = -110;
        "#;
        let mut visitor = make_test_visitor(code);
        let parsed = syn::parse_file(code).unwrap();
        visitor.visit_file(&parsed);
        assert_eq!(visitor.violations.len(), 0);
    }

    #[test]
    fn test_negative_unannotated_mod_tests_filename_rejected() {
        let code = r#"
            mod tests {
                pub const FORBIDDEN: i64 = -110;
            }
        "#;
        let mut visitor = make_test_visitor(code);
        let parsed = syn::parse_file(code).unwrap();
        visitor.visit_file(&parsed);
        assert_eq!(visitor.violations.len(), 1);
        assert_eq!(visitor.violations[0].symbol_or_literal, "-110");
    }

    #[test]
    fn test_positive_annotated_mod_arbitrary_name_allowed() {
        let code = r#"
            #[cfg(test)]
            mod my_oracle_suite {
                pub const FORBIDDEN: i64 = -110;
            }
        "#;
        let mut visitor = make_test_visitor(code);
        let parsed = syn::parse_file(code).unwrap();
        visitor.visit_file(&parsed);
        assert_eq!(visitor.violations.len(), 0);
    }

    #[test]
    fn test_negative_macro_rules_definition_containing_literal_rejected() {
        let code = r#"
            macro_rules! timeout {
                () => { -110_i64 };
            }
        "#;
        let mut visitor = make_test_visitor(code);
        let parsed = syn::parse_file(code).unwrap();
        visitor.visit_file(&parsed);
        assert_eq!(visitor.violations.len(), 1);
        assert!(visitor.violations[0].symbol_or_literal.contains("-110"));
    }

    #[test]
    fn test_negative_macro_rules_definition_containing_symbol_rejected() {
        let code = r#"
            macro_rules! timeout {
                () => { ETIMEDOUT };
            }
        "#;
        let mut visitor = make_test_visitor(code);
        let parsed = syn::parse_file(code).unwrap();
        visitor.visit_file(&parsed);
        assert_eq!(visitor.violations.len(), 1);
        assert!(
            visitor.violations[0]
                .symbol_or_literal
                .contains("ETIMEDOUT")
        );
    }

    #[test]
    fn test_negative_macro_invocation_containing_literal_rejected() {
        let code = r#"
            pub fn fail() {
                record!(-110_i64);
            }
        "#;
        let mut visitor = make_test_visitor(code);
        let parsed = syn::parse_file(code).unwrap();
        visitor.visit_file(&parsed);
        assert_eq!(visitor.violations.len(), 1);
        assert!(visitor.violations[0].symbol_or_literal.contains("-110"));
    }

    #[test]
    fn test_positive_prose_comments_allowed() {
        let code = r#"
            // The Linux kernel returns -110 (ETIMEDOUT) for expired timers.
            /* Substrate passes arbitrary caller result instead of ETIMEDOUT */
            #[doc = "Propagates caller-supplied result instead of hard-coding -110 (ETIMEDOUT)."]
            pub fn expire_timer(result: u64) -> u64 {
                result
            }
        "#;
        let mut visitor = make_test_visitor(code);
        let parsed = syn::parse_file(code).unwrap();
        visitor.visit_file(&parsed);
        assert_eq!(visitor.violations.len(), 0);
    }

    #[test]
    fn test_positive_test_only_oracle_assertions_allowed() {
        let code = r#"
            #[cfg(test)]
            mod tests {
                use super::*;
                #[test]
                fn test_linux_oracle() {
                    assert_eq!(result, (-110_i64) as u64);
                }
            }
        "#;
        let mut visitor = make_test_visitor(code);
        let parsed = syn::parse_file(code).unwrap();
        visitor.visit_file(&parsed);
        assert_eq!(visitor.violations.len(), 0);
    }

    #[test]
    fn test_positive_typed_caller_values_allowed() {
        let code = r#"
            pub fn expire_timer(result: u64) -> u64 {
                result
            }
            pub fn run() {
                let res = expire_timer(42);
            }
        "#;
        let mut visitor = make_test_visitor(code);
        let parsed = syn::parse_file(code).unwrap();
        visitor.visit_file(&parsed);
        assert_eq!(visitor.violations.len(), 0);
    }

    #[test]
    fn neutral_file_seam_rejects_personality_open_flags() {
        for symbol in ["O_RDONLY", "O_CREAT", "O_APPEND", "ENOENT", "ESTALE"] {
            let code = format!("pub fn open() {{ let _ = {symbol}; }}");
            let mut visitor = make_test_visitor(&code);
            visitor.visit_file(&syn::parse_file(&code).unwrap());
            assert!(!visitor.violations.is_empty(), "accepted {symbol}");
        }
        assert!(DEFAULT_SUBSTRATE_ALLOWLIST.contains(&"carrick-personality-api"));
    }

    fn make_test_visitor<'a>(code: &'a str) -> SourceCheckerVisitor<'a> {
        static FORBIDDEN: std::sync::LazyLock<BTreeSet<String>> = std::sync::LazyLock::new(|| {
            FORBIDDEN_ERRNO_SYMBOLS
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        });
        static LINES: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(Vec::new);
        let _ = code;
        SourceCheckerVisitor {
            substrate_crate: "carrick-sched-core",
            file_path: Path::new("src/lib.rs"),
            source_lines: &LINES,
            test_depth: 0,
            violations: Vec::new(),
            forbidden_symbols: &FORBIDDEN,
            out_of_line_modules: Vec::new(),
        }
    }
    #[test]
    fn image_build_tracks_neutral_owner_inputs() {
        // The image's rerun-if-changed list is derived from the nested EL1
        // build's dep-info, not hand-listed. The invariant is that build.rs
        // keeps deriving it, and that the emitted list is witnessed to cover
        // every neutral owner crate (`el1_image_inputs.rs`).
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let build = fs::read_to_string(repo.join("crates/carrick-el1-image/build.rs")).unwrap();
        for needle in [
            "carrick-el1.d",
            "read_depfile(",
            "derive_watch_list(",
            "cargo:rerun-if-changed={}",
        ] {
            assert!(
                build.contains(needle),
                "image rerun inputs are no longer derived from dep-info: missing {needle}"
            );
        }
        let witness =
            fs::read_to_string(repo.join("crates/carrick-el1-image/tests/el1_image_inputs.rs"))
                .unwrap();
        assert!(
            witness.contains("fn emitted_watch_list_tracks_neutral_owner_crates"),
            "the emitted-watch-list neutral owner witness is gone"
        );
        for dependency in [
            "carrick-core",
            "carrick-core-abi",
            "carrick-personality-api",
            "carrick-personality-linux",
        ] {
            assert!(
                witness.contains(&format!("\"{dependency}\"")),
                "image can retain stale {dependency}: witness does not pin it"
            );
        }
    }
    #[test]
    fn grant_pool_and_capacity_have_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let old_pool =
            fs::read_to_string(repo.join("crates/carrick-el1-abi/src/cow_grants.rs")).unwrap();
        assert!(
            !old_pool.contains("pub struct CowGrantPool"),
            "grant protocol must move, not be wrapped"
        );
        let old_capacity =
            fs::read_to_string(repo.join("crates/carrick-el1/src/alloc.rs")).unwrap();
        assert!(
            !old_capacity.contains("pub struct MetadataAllocatorCore"),
            "capacity must have one neutral owner"
        );
        let pool =
            fs::read_to_string(repo.join("crates/carrick-core-abi/src/mm/cow_pool.rs")).unwrap();
        assert!(pool.contains("pub struct CowGrantPool"));
        let capacity =
            fs::read_to_string(repo.join("crates/carrick-core/src/mm/capacity.rs")).unwrap();
        assert!(capacity.contains("pub struct MetadataAllocatorCore"));
        assert!(!capacity.contains("carrick_el1"));
    }
    #[test]
    fn moved_grant_capacity_witnesses_are_in_the_host_gate() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let recipes = fs::read_to_string(repo.join("justfile")).unwrap();
        let owner = recipes
            .split("test-mm-owner *ARGS:")
            .nth(1)
            .unwrap()
            .split("\ntest *ARGS:")
            .next()
            .unwrap();
        assert!(
            owner.contains("-p carrick-core -p carrick-core-abi --lib"),
            "moved grant and capacity tests must run in the host gate"
        );
    }
    #[test]
    fn grant_publication_and_wire_have_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let old =
            fs::read_to_string(repo.join("crates/carrick-el1-linux/src/mm_portal/production.rs"))
                .unwrap();
        assert!(
            !old.contains("fn apply_grant<"),
            "grant owner must move, not be wrapped"
        );
        let wire =
            fs::read_to_string(repo.join("crates/carrick-el1-abi/src/mm_portal_grant.rs")).unwrap();
        assert!(!wire.contains("pub struct PortalGrantSlot"));
        let owner = fs::read_to_string(repo.join("crates/carrick-core/src/mm/frames.rs")).unwrap();
        assert!(owner.contains("fn apply_grant<"));
        assert!(owner.contains("B::execute_grant"));
        assert!(!owner.contains("carrick_el1"));
    }
    #[test]
    fn frame_fault_admission_and_mailbox_have_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let old = fs::read_to_string(repo.join("crates/carrick-el1/src/fault.rs")).unwrap();
        assert!(!old.contains("fn root_admits_commit("));
        assert!(!old.contains("fn root_fault_admission<"));
        assert!(!old.contains("fn request_lazy_frames("));
        assert!(!old.contains("pub struct FileFaultVenue"));
        let wire = fs::read_to_string(repo.join("crates/carrick-el1-abi/src/lib.rs")).unwrap();
        assert!(!wire.contains("pub struct FrameGrantMailbox"));
        let owner = fs::read_to_string(repo.join("crates/carrick-core/src/mm/fault.rs")).unwrap();
        assert!(owner.contains("pub fn root_fault_admission<"));
        assert!(owner.contains("pub fn request_lazy_frames("));
        assert!(!owner.contains("carrick_el1"));
    }
    #[test]
    fn residency_retirement_has_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let native =
            fs::read_to_string(repo.join("crates/carrick-runtime/src/hvpatch/asid.rs")).unwrap();
        assert!(!native.contains("struct ResidencyState"));
        assert!(!native.contains("struct AsidResidency {"));
        assert!(!native.contains("struct AsidLoad {"));
        let owner =
            fs::read_to_string(repo.join("crates/carrick-core/src/mm/retirement.rs")).unwrap();
        assert!(owner.contains("pub struct AddressResidency"));
        assert!(owner.contains("pub fn wait_for_admitted_loads"));
        assert!(!owner.contains("carrick_runtime"));
        assert!(!owner.contains("carrick_el1"));
    }
    #[test]
    fn root_retirement_receipt_has_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let native =
            fs::read_to_string(repo.join("crates/carrick-runtime/src/hvpatch/stage1_mm.rs"))
                .unwrap();
        assert!(!native.contains("pub struct Stage1RootRetirementTicket"));
        assert!(!native.contains("root_retirement_nonce:"));
        assert!(!native.contains("root_ticket_issued:"));
        let owner =
            fs::read_to_string(repo.join("crates/carrick-core/src/mm/retirement.rs")).unwrap();
        assert!(owner.contains("pub struct RootQuarantine"));
        assert!(owner.contains("pub fn complete_root"));
        assert!(owner.contains("!self.is_complete()"));
    }
    #[test]
    fn logical_frame_references_have_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let native =
            fs::read_to_string(repo.join("crates/carrick-kernel/src/kernel/frame_inventory.rs"))
                .unwrap();
        assert!(!native.contains("mapping_count: u32,"));
        assert!(!native.contains("retire_on_last_unmap: bool,"));
        let owner = fs::read_to_string(repo.join("crates/carrick-core/src/mm/frames.rs")).unwrap();
        assert!(owner.contains("pub struct FrameReferences"));
        assert!(owner.contains("pub fn request_retirement"));
    }
    #[test]
    fn pin_retirement_has_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let native =
            fs::read_to_string(repo.join("crates/carrick-vmm-hvf/src/trap/carrier_custody.rs"))
                .unwrap();
        assert!(!native.contains("pub(crate) struct CarrierStage2Pin {"));
        assert!(!native.contains("snapshot.pin_count ="));
        assert!(!native.contains("record.snapshot.retirement_requested = true;"));
        let owner =
            fs::read_to_string(repo.join("crates/carrick-core/src/mm/retirement.rs")).unwrap();
        assert!(owner.contains("pub fn pin_record"));
        assert!(owner.contains("pub fn prepare_record_retirement"));
        assert!(owner.contains("pub fn settle_record_retirement"));
    }
    #[test]
    fn inventory_receipts_have_one_neutral_definition() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let native = fs::read_to_string(repo.join("crates/carrick-hal/src/kernel.rs")).unwrap();
        assert!(!native.contains("pub struct FrameInventoryApplyReceipt"));
        assert!(!native.contains("pub struct FrameInventoryRetirementReceipt"));
        assert!(!native.contains("hal_id!(FrameId)"));
        let wire =
            fs::read_to_string(repo.join("crates/carrick-core-abi/src/mm/inventory.rs")).unwrap();
        assert!(wire.contains("pub struct FrameInventoryApplyReceipt"));
        assert!(wire.contains("binary_search"));
        assert!(!wire.contains("carrick_hal"));
    }

    #[test]
    fn table_capacity_retirement_loop_has_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let native =
            fs::read_to_string(repo.join("crates/carrick-aarch64/src/stage1_authority.rs"))
                .unwrap();
        assert!(!native.contains("while index < inner.published_arenas.len()"));
        assert!(!native.contains("pub enum TableArenaRetirement"));
        let owner =
            fs::read_to_string(repo.join("crates/carrick-core/src/mm/retirement.rs")).unwrap();
        assert!(owner.contains("pub fn retire_table_arenas"));
    }

    #[test]
    fn pending_retirement_validation_has_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let native = fs::read_to_string(repo.join("crates/carrick-vmm-hvf/src/trap.rs")).unwrap();
        assert!(!native.contains("struct PendingRetirementAudit {"));
        assert!(!native.contains("fn authenticate_pending_retirement("));
        let owner =
            fs::read_to_string(repo.join("crates/carrick-core/src/mm/retirement.rs")).unwrap();
        assert!(owner.contains("pub fn authenticate_pending_retirement<"));
        assert!(owner.contains("binary_search"));
    }

    #[test]
    fn lease_closure_and_publication_drain_have_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let native =
            fs::read_to_string(repo.join("crates/carrick-runtime/src/hvpatch/stage1_mm.rs"))
                .unwrap();
        assert!(!native.contains("enum Stage1MmLeaseLifecycle"));
        assert!(!native.contains("self.residency.wait_for_admitted_loads();"));
        let owner =
            fs::read_to_string(repo.join("crates/carrick-core/src/mm/retirement.rs")).unwrap();
        assert!(owner.contains("pub struct LeaseGate"));
        assert!(owner.contains("pub fn drain_publication"));
    }

    #[test]
    fn wait_records_and_edit_coordination_have_one_neutral_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let neutral_abi =
            fs::read_to_string(repo.join("crates/carrick-core-abi/src/wait.rs")).unwrap();
        assert!(neutral_abi.contains("pub struct OperationResumePc"));
        assert!(neutral_abi.contains("pub struct ObjectParked"));
        assert!(neutral_abi.contains("pub struct PortalWaitEnrollment"));
        assert!(neutral_abi.contains("pub enum EditWaitOutcome"));

        let lifecycle_abi =
            fs::read_to_string(repo.join("crates/carrick-core-abi/src/lifecycle.rs")).unwrap();
        assert!(lifecycle_abi.contains("pub struct ThreadLedgerActivity"));

        let old_portal_abi =
            fs::read_to_string(repo.join("crates/carrick-el1-abi/src/mm_portal.rs")).unwrap();
        assert!(
            !old_portal_abi.contains("pub struct PortalWaitEnrollment {"),
            "ARM ABI must not retain displaced PortalWaitEnrollment definition"
        );

        let old_lifecycle_abi =
            fs::read_to_string(repo.join("crates/carrick-el1-abi/src/thread_lifecycle.rs"))
                .unwrap();
        assert!(
            !old_lifecycle_abi.contains("pub struct ThreadLedgerActivity {"),
            "ARM ABI must not retain displaced ThreadLedgerActivity definition"
        );

        let neutral_core =
            fs::read_to_string(repo.join("crates/carrick-core/src/wait.rs")).unwrap();
        assert!(neutral_core.contains("pub fn coordinate_prepared_edit_wait"));
        assert!(neutral_core.contains("pub fn park_object_record"));
        assert!(neutral_core.contains("pub fn take_object_operation"));
        assert!(!neutral_core.contains("carrick_el1"));

        let old_edit_wait =
            fs::read_to_string(repo.join("crates/carrick-el1-linux/src/mm_portal/edit_wait.rs"))
                .unwrap();
        assert!(
            old_edit_wait.contains("coordinate_prepared_edit_wait"),
            "EL1 edit_wait must delegate to carrick-core"
        );
        assert!(
            old_edit_wait.contains("carrick_core::wait"),
            "EL1 edit_wait must import from carrick_core::wait"
        );

        let old_object_wait =
            fs::read_to_string(repo.join("crates/carrick-el1/src/sched/object_wait.rs")).unwrap();
        assert!(
            old_object_wait.contains("carrick_core::wait::"),
            "EL1 object_wait must delegate to carrick-core"
        );

        let core_manifest =
            fs::read_to_string(repo.join("crates/carrick-core/Cargo.toml")).unwrap();
        let deps_section = core_manifest.split("[dev-dependencies]").next().unwrap();
        assert!(!deps_section.contains("carrick-el1"));
        let core_abi_manifest =
            fs::read_to_string(repo.join("crates/carrick-core-abi/Cargo.toml")).unwrap();
        assert!(!core_abi_manifest.contains("carrick-el1"));
    }
    #[test]
    fn order6_lifecycle_has_one_shared_owner() {
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let pending =
            fs::read_to_string(repo.join("crates/carrick-personality-linux/src/dispatch.rs"))
                .unwrap();
        assert!(
            !pending.contains("fn lifecycle(&mut self"),
            "order 6 must remove lifecycle from PendingFamilies"
        );
        let abi = fs::read_to_string(repo.join("crates/carrick-el1-abi/src/thread_lifecycle.rs"))
            .unwrap();
        assert!(
            abi.contains("pub struct ThreadControlSlot {"),
            "Cut C1 (#3737): Carrick's thread lifecycle records live in carrick-el1-abi"
        );
        let linux_abi =
            fs::read_to_string(repo.join("crates/carrick-personality-linux/src/abi/thread.rs"))
                .unwrap();
        assert!(
            !linux_abi.contains("pub struct ThreadControlSlot {"),
            "personality must re-export ThreadControlSlot from carrick-el1-abi without a second definition"
        );
        let arm =
            fs::read_to_string(repo.join("crates/carrick-el1-linux/src/lifecycle.rs")).unwrap();
        for body in [
            "fn serve_clone",
            "fn serve_exit",
            "fn serve_sigprocmask",
            "fn serve_sigaltstack",
        ] {
            assert!(!arm.contains(body), "displaced ARM policy: {body}");
        }
        let core = fs::read_to_string(repo.join("crates/carrick-core/src/lifecycle.rs")).unwrap();
        assert!(core.contains("pub trait Lifecycle"));
    }

    fn signal_delivery_owner_is_unique(shared: &str, x86: &str) -> bool {
        let Some(wrapper) = x86
            .split_once("pub(crate) fn deliver_signal_on_syscall_return(")
            .and_then(|(_, rest)| rest.split_once("pub fn signal_user_return("))
            .map(|(body, _)| body)
        else {
            return false;
        };
        shared.contains("process.take_checkpoint_delivery_with_restore(")
            && shared.contains("policy::handler_block_mask(")
            && shared.contains("process.force_sigsegv(")
            && wrapper
                .contains("carrick_el1_linux::signal_delivery::deliver_signal_on_syscall_return(")
            && [
                "take_deliverable_after_suspend(",
                "take_checkpoint_delivery_with_restore(",
                "policy::handler_block_mask(",
                "delivery_stack(",
            ]
            .into_iter()
            .all(|selection| !x86.contains(selection))
    }

    #[test]
    fn x86_signal_delivery_selects_through_one_shared_owner() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let shared =
            fs::read_to_string(repo.join("crates/carrick-el1-linux/src/signal_delivery.rs"))
                .unwrap();
        let x86 = fs::read_to_string(repo.join("crates/carrick-x86-cpl0/src/linux_personality.rs"))
            .unwrap();
        assert!(signal_delivery_owner_is_unique(&shared, &x86));
        assert!(!signal_delivery_owner_is_unique(
            &shared,
            &x86.replace(
                "pub fn signal_user_return(",
                "process.take_deliverable_after_suspend(); pub fn signal_user_return(",
            ),
        ));
        assert!(!signal_delivery_owner_is_unique(
            &shared,
            &x86.replace(
                "carrick_el1_linux::signal_delivery::deliver_signal_on_syscall_return(",
                "bypass_shared_signal_delivery(",
            ),
        ));
    }
}

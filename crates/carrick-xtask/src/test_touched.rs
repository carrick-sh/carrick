//! Diff selection over the existing just-test command authority.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(clap::Args, Debug)]
pub struct TestTouchedArgs {
    /// Git revision to compare with HEAD (committed changes only).
    pub base: String,
    /// Print the selected crates and source commands without running tests.
    #[arg(long)]
    pub plan: bool,
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !out.pop() {
                    out.push(component);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn module_path_attr(meta: &syn::Meta) -> Option<String> {
    let syn::Meta::NameValue(value) = meta else {
        return None;
    };
    if !value.path.is_ident("path") {
        return None;
    }
    let syn::Expr::Lit(expr) = &value.value else {
        return None;
    };
    match &expr.lit {
        syn::Lit::Str(path) => Some(path.value()),
        _ => None,
    }
}

fn module_explicit_paths(attrs: &[syn::Attribute]) -> (Vec<String>, bool) {
    let mut paths = Vec::new();
    let mut unconditional = false;
    for attr in attrs {
        if let Some(path) = module_path_attr(&attr.meta) {
            paths.push(path);
            unconditional = true;
            continue;
        }
        if let syn::Meta::List(list) = &attr.meta
            && list.path.is_ident("cfg_attr")
            && let Ok(args) = list.parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
        {
            for path in args.iter().skip(1).filter_map(module_path_attr) {
                paths.push(path);
            }
        }
    }
    (paths, unconditional)
}

fn collect_module_file(
    src_path: &Path,
    pkg_name: &str,
    target_root: bool,
    explicit_path: bool,
    seen: &mut BTreeSet<PathBuf>,
    owners: &mut BTreeMap<PathBuf, BTreeSet<String>>,
) {
    let normalized = normalize_path(src_path);
    if !seen.insert(normalized.clone()) {
        return;
    }
    owners
        .entry(normalized.clone())
        .or_default()
        .insert(pkg_name.to_owned());
    let Ok(source) = std::fs::read_to_string(&normalized) else {
        return;
    };
    if !source.contains("mod") {
        return;
    }
    let Ok(file) = syn::parse_file(&source) else {
        return;
    };
    let Some(parent) = normalized.parent() else {
        return;
    };
    let stem = normalized.file_stem().unwrap_or_default();
    let module_dir =
        if target_root || explicit_path || matches!(stem.to_str(), Some("lib" | "main" | "mod")) {
            parent.to_path_buf()
        } else {
            parent.join(stem)
        };
    collect_module_items(file.items, &module_dir, parent, pkg_name, seen, owners);
}

fn collect_module_items(
    items: Vec<syn::Item>,
    module_dir: &Path,
    explicit_base: &Path,
    pkg_name: &str,
    seen: &mut BTreeSet<PathBuf>,
    owners: &mut BTreeMap<PathBuf, BTreeSet<String>>,
) {
    for item in items {
        let syn::Item::Mod(module) = item else {
            continue;
        };
        let module_name = module.ident.to_string();
        let (explicit_paths, unconditional) = module_explicit_paths(&module.attrs);
        if let Some((_, nested)) = module.content {
            for rel in &explicit_paths {
                let nested_dir = explicit_base.join(rel);
                collect_module_items(
                    nested.clone(),
                    &nested_dir,
                    &nested_dir,
                    pkg_name,
                    seen,
                    owners,
                );
            }
            if !unconditional {
                let nested_dir = module_dir.join(&module_name);
                collect_module_items(nested, &nested_dir, &nested_dir, pkg_name, seen, owners);
            }
            continue;
        }
        for rel in &explicit_paths {
            collect_module_file(
                &explicit_base.join(rel),
                pkg_name,
                false,
                true,
                seen,
                owners,
            );
        }
        if !unconditional {
            for candidate in [
                module_dir.join(format!("{module_name}.rs")),
                module_dir.join(&module_name).join("mod.rs"),
            ] {
                if candidate.is_file() {
                    collect_module_file(&candidate, pkg_name, false, false, seen, owners);
                }
            }
        }
    }
}

fn collect_path_owners(packages: &[&Value]) -> BTreeMap<PathBuf, BTreeSet<String>> {
    let mut owners = BTreeMap::new();
    for p in packages {
        let Some(name) = p["name"].as_str() else {
            continue;
        };
        let Some(targets) = p["targets"].as_array() else {
            continue;
        };
        let mut seen = BTreeSet::new();
        for target in targets {
            let Some(src_path) = target["src_path"].as_str() else {
                continue;
            };
            collect_module_file(
                Path::new(src_path),
                name,
                true,
                false,
                &mut seen,
                &mut owners,
            );
        }
    }
    owners
}

fn selection(root: &Path, meta: &Value, paths: &[PathBuf]) -> Result<BTreeSet<String>> {
    if paths.is_empty() {
        return Ok(BTreeSet::new());
    }
    let members = meta["workspace_members"]
        .as_array()
        .ok_or("missing members")?;
    let packages: Vec<_> = meta["packages"]
        .as_array()
        .ok_or("missing packages")?
        .iter()
        .filter(|p| members.contains(&p["id"]))
        .collect();
    let path_owners = collect_path_owners(&packages);
    let mut selected = BTreeSet::new();
    for path in paths {
        let full = normalize_path(&root.join(path));
        // Longest prefix handles nested workspace packages without selecting parents.
        let owner = packages
            .iter()
            .filter_map(|p| {
                let directory = normalize_path(Path::new(p["manifest_path"].as_str()?).parent()?);
                full.starts_with(&directory).then_some((directory, *p))
            })
            .max_by_key(|(dir, _)| dir.components().count());
        let mut matched = false;
        if let Some((_, p)) = owner {
            selected.insert(p["name"].as_str().ok_or("missing name")?.to_owned());
            matched = true;
        }
        if let Some(includers) = path_owners.get(&full) {
            selected.extend(includers.iter().cloned());
            matched = true;
        }
        if !matched
            && (matches!(
                path.to_str(),
                Some("Cargo.toml" | "Cargo.lock" | "justfile" | "rust-toolchain.toml")
            ) || [".cargo", "scripts", "crates", ".github"]
                .iter()
                .any(|prefix| path.starts_with(prefix)))
        {
            // Shared build/test inputs have no single owner. Documentation and
            // other non-build files outside packages do not touch a crate.
            selected.extend(
                packages
                    .iter()
                    .filter_map(|p| p["name"].as_str().map(str::to_owned)),
            );
        }
    }
    loop {
        let before = selected.len();
        for p in &packages {
            if p["dependencies"]
                .as_array()
                .ok_or("missing dependencies")?
                .iter()
                .any(|d| {
                    d["path"].is_string()
                        && d["name"].as_str().is_some_and(|n| selected.contains(n))
                })
            {
                selected.insert(p["name"].as_str().ok_or("missing name")?.to_owned());
            }
        }
        if selected.len() == before {
            return Ok(selected);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostLane {
    Runs,
    Unavailable,
    NoTests,
}

fn classify_host_lane(
    by_package_keys: &BTreeSet<String>,
    crate_name: &str,
    has_tests: bool,
) -> HostLane {
    if by_package_keys.contains(crate_name) {
        HostLane::Runs
    } else if has_tests {
        HostLane::Unavailable
    } else {
        HostLane::NoTests
    }
}

pub fn run(root: &Path, args: TestTouchedArgs) -> Result<()> {
    let root = root.canonicalize()?;
    let jobs: usize = std::env::var("JOBS")
        .unwrap_or_else(|_| "3".into())
        .parse()?;
    if jobs == 0 {
        return Err("JOBS must be positive".into());
    }
    let diff = Command::new("git")
        .args([
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            &format!("{}..HEAD", args.base),
            "--",
        ])
        .current_dir(&root)
        .output()?;
    if !diff.status.success() {
        return Err(String::from_utf8_lossy(&diff.stderr).into_owned().into());
    }
    let paths = diff
        .stdout
        .split(|b| *b == 0)
        .filter(|b| !b.is_empty())
        .map(|b| String::from_utf8(b.to_vec()).map(PathBuf::from))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let meta = crate::test_batch::metadata(&root)?;
    let selected = selection(&root, &meta, &paths)?;
    if selected.is_empty() {
        println!("test-touched: no changed workspace inputs");
        return Ok(());
    }
    if !Command::new("python3")
        .arg("scripts/migrate/check-serial-host-tests.py")
        .current_dir(&root)
        .status()?
        .success()
    {
        return Err("serial_host authority check failed".into());
    }
    // Capture the actual recipe, including its platform closure, host lanes,
    // test-support features and all serial exceptions. No independent table.
    let records = crate::test_shards::records_with_units(&root, "test", &[])?;
    let mut units = BTreeMap::<String, Vec<Vec<String>>>::new();
    for (index, record) in records.into_iter().enumerate() {
        let key = if record[0].is_empty() {
            format!("direct:{index}")
        } else {
            record[0].clone()
        };
        units.entry(key).or_default().push(record[1..].to_vec());
    }
    let mut by_package = BTreeMap::<String, Vec<Vec<Vec<String>>>>::new();
    for records in units.into_values() {
        let mut packages = BTreeSet::new();
        for record in &records {
            let lane = crate::test_batch::parse(record.clone(), &meta)?;
            for package in meta["packages"].as_array().ok_or("missing packages")? {
                if (lane.doc
                    && lane
                        .packages
                        .contains(package["name"].as_str().ok_or("missing name")?))
                    || lane
                        .targets
                        .iter()
                        .any(|(id, _)| Some(id.as_str()) == package["id"].as_str())
                {
                    packages.insert(package["name"].as_str().ok_or("missing name")?.to_owned());
                }
            }
        }
        for name in packages.intersection(&selected) {
            by_package
                .entry(name.clone())
                .or_default()
                .push(records.clone());
        }
    }
    let available_lanes: BTreeSet<String> = by_package.keys().cloned().collect();
    let mut failures = Vec::new();
    let mut unavailable = Vec::new();
    for name in selected {
        println!("test-touched: {name}");
        let has_tests = meta["packages"]
            .as_array()
            .ok_or("missing packages")?
            .iter()
            .find(|p| p["name"].as_str() == Some(&name))
            .and_then(|p| p["targets"].as_array())
            .is_some_and(|targets| targets.iter().any(|t| t["test"] == true));
        match classify_host_lane(&available_lanes, &name, has_tests) {
            HostLane::Unavailable => {
                let reason = format!("{name}: no just test selection on {}", std::env::consts::OS);
                if args.plan {
                    println!("test-touched: {reason}");
                } else {
                    println!("test-touched: UNAVAILABLE: {reason}");
                    unavailable.push(name);
                }
                continue;
            }
            HostLane::NoTests => {
                println!(
                    "test-touched: {name}: no just test selection on {}",
                    std::env::consts::OS
                );
                continue;
            }
            HostLane::Runs => {}
        }
        let Some(records) = by_package.get(&name) else {
            return Err(format!("internal error: missing lane records for {name}").into());
        };
        if args.plan {
            for unit in records {
                println!("  {unit:?}");
            }
            continue;
        }
        let preflight: Result<()> = match name.as_str() {
            "carrick-xtask" => crate::fixtures::reject_ambient_overrides()
                .map_err(|e| format!("host configuration unavailable: {e}").into())
                .and_then(|()| {
                    if crate::target_prune::lsof_binary().is_none() {
                        return Err("host facility unavailable: lsof is required by carrick-xtask target-prune tests".into());
                    }
                    let version = Command::new("rsync").arg("--version").output()
                        .map_err(|e| format!("host facility unavailable: rsync is required by carrick-xtask remote-accept tests: {e}"))?;
                    if !version.status.success() {
                        return Err(format!("host facility unavailable: rsync --version failed: {}", String::from_utf8_lossy(&version.stderr)).into());
                    }
                    Ok(())
                }),
            _ => Ok(()),
        };
        if let Err(e) = preflight {
            eprintln!("test-touched: {name}: {e}");
            failures.push(format!("{name}: {e}"));
            continue;
        }
        let only = BTreeSet::from([name.clone()]);
        let mut red = false;
        // Sequential execution also prevents serial_host processes racing with
        // another crate's tests. JOBS bounds Cargo, not merely the outer runner.
        for record in records {
            if let Err(e) = crate::test_batch::selected_records(&root, record.clone(), &only, jobs)
            {
                eprintln!("test-touched: {name}: {e}");
                red = true;
            }
        }
        if red {
            failures.push(name.clone());
        }
        println!(
            "test-touched: {name}: {}",
            if red { "FAIL" } else { "PASS" }
        );
    }
    if !unavailable.is_empty() {
        println!(
            "test-touched: UNAVAILABLE lanes (not failures): {}",
            unavailable.join(", ")
        );
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!("test-touched failures: {}", failures.join(", ")).into())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn classify_host_lane_distinguishes_runs_unavailable_and_no_tests() {
        let lanes = BTreeSet::from(["carrick-kernel".to_owned(), "carrick-xtask".to_owned()]);
        assert_eq!(
            classify_host_lane(&lanes, "carrick-vmm-hvf", true),
            HostLane::Unavailable
        );
        assert_eq!(
            classify_host_lane(&lanes, "carrick-kernel", true),
            HostLane::Runs
        );
        assert_eq!(
            classify_host_lane(&lanes, "carrick-kernel", false),
            HostLane::Runs
        );
        assert_eq!(
            classify_host_lane(&lanes, "carrick-x86-cpl0", false),
            HostLane::NoTests
        );
    }
    #[test]
    fn sched_change_selects_transitive_reverse_dependencies() {
        let package = |name: &str, deps: Vec<Value>| {
            serde_json::json!({
                "id": name, "name": name, "manifest_path": format!("/repo/crates/{name}/Cargo.toml"), "dependencies": deps
            })
        };
        let dep = |name| serde_json::json!({"name": name, "path": format!("/repo/crates/{name}")});
        let meta = serde_json::json!({"workspace_members": ["carrick-sched-core", "kernel", "runtime", "unrelated"], "packages": [
            package("carrick-sched-core", vec![]), package("kernel", vec![dep("carrick-sched-core")]),
            package("runtime", vec![dep("kernel")]), package("unrelated", vec![])
        ]});
        assert_eq!(
            selection(
                Path::new("/repo"),
                &meta,
                &[PathBuf::from("crates/carrick-sched-core/src/lib.rs")]
            )
            .unwrap(),
            BTreeSet::from([
                "carrick-sched-core".into(),
                "kernel".into(),
                "runtime".into()
            ])
        );
        assert!(
            selection(Path::new("/repo"), &meta, &[PathBuf::from("AGENTS.md")])
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            selection(Path::new("/repo"), &meta, &[PathBuf::from("Cargo.lock")])
                .unwrap()
                .len(),
            4
        );
    }

    #[test]
    fn path_included_file_selects_owning_crate_and_reverse_deps() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let write = |rel: &str, body: &str| {
            let full = root.join(rel);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, body).unwrap();
        };

        // Crate `owner` pulls in an external fixture file via #[path], a chained
        // #[path] file from inside that module, and a #[cfg_attr(..., path = "...")]
        // file. `downstream` depends on `owner`; `unrelated` does not.
        write(
            "crates/owner/src/lib.rs",
            r#"
#[path = "../../../fixtures/shared/sample.rs"]
mod sample;
#[cfg_attr(test, path = "../../../fixtures/shared/cfg_only.rs")]
mod cfg_only;
"#,
        );
        write(
            "fixtures/shared/sample.rs",
            r#"#[path = "nested/leaf.rs"] mod leaf;"#,
        );
        write(
            "fixtures/shared/nested/leaf.rs",
            "pub const LEAF: u8 = 1;\n",
        );
        write(
            "fixtures/shared/cfg_only.rs",
            "pub const CFG_ONLY: u8 = 2;\n",
        );
        write("crates/downstream/src/lib.rs", "pub fn use_owner() {}\n");
        write("crates/unrelated/src/lib.rs", "pub fn other() {}\n");

        let package = |name: &str, deps: Vec<Value>| {
            let manifest = root.join(format!("crates/{name}/Cargo.toml"));
            let src = root.join(format!("crates/{name}/src/lib.rs"));
            serde_json::json!({
                "id": name,
                "name": name,
                "manifest_path": manifest.to_str().unwrap(),
                "dependencies": deps,
                "targets": [{ "kind": ["lib"], "src_path": src.to_str().unwrap() }]
            })
        };
        let dep = |name: &str| {
            serde_json::json!({
                "name": name,
                "path": root.join(format!("crates/{name}")).to_str().unwrap()
            })
        };
        let meta = serde_json::json!({
            "workspace_members": ["owner", "downstream", "unrelated"],
            "packages": [
                package("owner", vec![]),
                package("downstream", vec![dep("owner")]),
                package("unrelated", vec![]),
            ]
        });

        let expected = BTreeSet::from(["owner".to_owned(), "downstream".to_owned()]);
        for included in [
            "fixtures/shared/sample.rs",
            "fixtures/shared/nested/leaf.rs",
            "fixtures/shared/cfg_only.rs",
        ] {
            assert_eq!(
                selection(&root, &meta, &[PathBuf::from(included)]).unwrap(),
                expected,
                "changing {included} must select owner and downstream"
            );
        }
    }
}

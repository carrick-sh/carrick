//! Compile a recipe's complete selection once, then execute its libtest lanes.
//! Recipes remain the authority for targets, filters and process environments.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(clap::Args, Debug)]
pub struct TestBatchArgs {
    /// Maximum Cargo compilation jobs.
    #[arg(long)]
    pub jobs: Option<usize>,
    /// Recipe whose Cargo test commands define the lanes.
    pub recipe: String,
    /// Compile the unified selection without executing binaries or rustdoc.
    #[arg(long)]
    pub no_run: bool,
    /// Export the compiled union (including CLI fixtures) as a portable CI tarball.
    #[arg(long, conflicts_with = "artifacts")]
    pub export: Option<PathBuf>,
    /// Run a selection from an extracted batch, failing on feature or target drift.
    #[arg(long)]
    pub artifacts: Option<PathBuf>,
    /// Extra arguments passed to the source recipe (for example --no-run).
    #[arg(last = true)]
    pub args: Vec<String>,
}

pub(crate) struct Lane {
    pub(crate) record: Vec<String>,
    pub(crate) packages: BTreeSet<String>,
    pub(crate) targets: BTreeSet<(String, String)>,
    features: BTreeSet<String>,
    pub(crate) harness: Vec<String>,
    pub(crate) doc: bool,
    implicit_doc: bool,
    no_run: bool,
    no_default: bool,
    all_features: bool,
    target_dir: Option<String>,
}

pub(crate) fn metadata(root: &Path) -> Result<Value> {
    let out = crate::command::offline_cargo()
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(root)
        .output()?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned().into());
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

pub(crate) fn parse(record: Vec<String>, meta: &Value) -> Result<Lane> {
    let start = record
        .iter()
        .skip(3)
        .position(|s| s == "test")
        .ok_or("missing cargo test")?
        + 4;
    let mut lane = Lane {
        record: record.clone(),
        packages: BTreeSet::new(),
        targets: BTreeSet::new(),
        features: BTreeSet::new(),
        harness: Vec::new(),
        doc: false,
        implicit_doc: false,
        no_run: false,
        no_default: false,
        all_features: false,
        target_dir: None,
    };
    let mut excludes = BTreeSet::new();
    let mut kinds = BTreeSet::new();
    let mut tests = BTreeSet::new();
    let mut workspace = false;
    let mut i = start;
    while i < record.len() {
        let arg = &record[i];
        match arg.as_str() {
            "--" => {
                lane.harness.extend_from_slice(&record[i + 1..]);
                break;
            }
            "-p" | "--package" | "--exclude" | "--test" | "--bin" | "--features"
            | "--target-dir" => {
                i += 1;
                let value = record.get(i).ok_or("missing option value")?;
                match arg.as_str() {
                    "-p" | "--package" => {
                        lane.packages.insert(value.clone());
                    }
                    "--exclude" => {
                        excludes.insert(value.clone());
                    }
                    "--test" => {
                        tests.insert(("test".to_owned(), value.clone()));
                    }
                    "--bin" => {
                        tests.insert(("bin".to_owned(), value.clone()));
                    }
                    "--target-dir" => lane.target_dir = Some(value.clone()),
                    _ => {
                        lane.features.extend(
                            value
                                .split([',', ' '])
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned),
                        );
                    }
                }
            }
            "--workspace" => workspace = true,
            "--lib" => {
                kinds.insert("lib");
            }
            "--bins" => {
                kinds.insert("bin");
            }
            "--tests" => {
                kinds.extend(["lib", "bin", "test"]);
            }
            "--doc" => lane.doc = true,
            "--no-default-features" => lane.no_default = true,
            "--all-features" => lane.all_features = true,
            "--no-run" => lane.no_run = true,
            "--locked" | "--no-fail-fast" => {}
            s if !s.starts_with('-') => lane.harness.push(arg.clone()),
            _ => return Err(format!("unsupported batch option {arg}").into()),
        }
        i += 1;
    }
    lane.implicit_doc = !lane.doc && kinds.is_empty() && tests.is_empty();
    let packages = meta["packages"]
        .as_array()
        .ok_or("missing metadata packages")?;
    if workspace || lane.packages.is_empty() {
        let members = if workspace {
            &meta["workspace_members"]
        } else {
            &meta["workspace_default_members"]
        };
        for pkg in packages {
            if members
                .as_array()
                .is_some_and(|ids| ids.contains(&pkg["id"]))
            {
                lane.packages
                    .insert(pkg["name"].as_str().ok_or("missing name")?.to_owned());
            }
        }
    }
    lane.packages.retain(|p| !excludes.contains(p));
    for pkg in packages {
        if !lane
            .packages
            .contains(pkg["name"].as_str().ok_or("missing name")?)
        {
            continue;
        }
        for target in pkg["targets"].as_array().ok_or("missing targets")? {
            let kind = target["kind"][0].as_str().ok_or("missing target kind")?;
            let name = target["name"].as_str().ok_or("missing target name")?;
            if target["test"].as_bool() == Some(true)
                && ((kinds.is_empty()
                    && tests.is_empty()
                    && matches!(kind, "lib" | "bin" | "test"))
                    || kinds.contains(kind)
                    || tests.contains(&(kind.to_owned(), name.to_owned())))
            {
                lane.targets.insert((
                    pkg["id"].as_str().ok_or("missing package id")?.to_owned(),
                    name.to_owned(),
                ));
            }
        }
    }
    Ok(lane)
}

pub fn run(root: &Path, args: TestBatchArgs) -> Result<()> {
    let root = root.canonicalize()?;
    // The exact-coverage gate captures the source commands and their batch grouping
    // so check-test-shards can verify both command selections and per-binary features.
    if let Some(capture) = std::env::var_os("CARRICK_TEST_CAPTURE") {
        let batch_unit = format!(
            "batch:{}:{}:{}",
            std::process::id(),
            args.recipe,
            args.args.join(" ")
        );
        let status = Command::new("just")
            .arg(&args.recipe)
            .args(&args.args)
            .current_dir(&root)
            .env("CARRICK_TEST_CAPTURE", capture)
            .env("CARRICK_TEST_BATCH_UNIT", batch_unit)
            .status()?;
        return if status.success() {
            Ok(())
        } else {
            Err("source recipe failed".into())
        };
    }
    let imported = args
        .artifacts
        .as_ref()
        .map(|path| -> Result<BatchArtifact> {
            let manifest: BatchArtifact = serde_json::from_slice(&std::fs::read(root.join(path))?)?;
            // env!(CARGO_MANIFEST_DIR) and CARGO_BIN_EXE in fixture binaries refer
            // to this path. Never silently run an artifact from another checkout.
            if manifest.root.canonicalize()? != root {
                return Err("batch artifact checkout path differs".into());
            }
            Ok(manifest)
        })
        .transpose()?;
    let meta = match &imported {
        Some(m) => m.metadata.clone(),
        None => metadata(&root)?,
    };
    let lanes = crate::test_shards::records(&root, &args.recipe, &args.args)?
        .into_iter()
        .map(|record| parse(record, &meta))
        .collect::<Result<Vec<_>>>()?;
    execute(&root, args, imported, meta, lanes)
}

/// Run a captured source command with its original compile-time feature closure,
/// selecting only the requested packages' test executables. Keeping the compile
/// unit intact is essential: narrowing Cargo's package set changes dev features.
pub(crate) fn selected_records(
    root: &Path,
    records: Vec<Vec<String>>,
    selected: &BTreeSet<String>,
    jobs: usize,
) -> Result<()> {
    let meta = metadata(root)?;
    let lanes = records
        .into_iter()
        .map(|record| parse(record, &meta))
        .collect::<Result<Vec<_>>>()?;
    let ids: BTreeSet<_> = meta["packages"]
        .as_array()
        .ok_or("missing packages")?
        .iter()
        .filter(|p| selected.contains(p["name"].as_str().unwrap_or_default()))
        .filter_map(|p| p["id"].as_str().map(str::to_owned))
        .collect();
    let execution_targets: BTreeSet<_> = lanes
        .iter()
        .flat_map(|l| l.targets.iter())
        .filter(|(id, _)| ids.contains(id))
        .cloned()
        .collect();
    if execution_targets.is_empty() && !lanes.iter().any(|lane| lane.doc) {
        return Ok(());
    }
    let args = TestBatchArgs {
        jobs: Some(jobs),
        recipe: String::new(),
        no_run: false,
        export: None,
        artifacts: None,
        args: Vec::new(),
    };
    execute_selected(root, args, None, meta, lanes, Some(execution_targets))
}

fn execute(
    root: &Path,
    args: TestBatchArgs,
    imported: Option<BatchArtifact>,
    meta: Value,
    lanes: Vec<Lane>,
) -> Result<()> {
    execute_selected(root, args, imported, meta, lanes, None)
}

fn execute_selected(
    root: &Path,
    args: TestBatchArgs,
    imported: Option<BatchArtifact>,
    meta: Value,
    mut lanes: Vec<Lane>,
    execution_targets: Option<BTreeSet<(String, String)>>,
) -> Result<()> {
    if lanes.is_empty() {
        return Err("batch selected no tests".into());
    }
    let (packages, features, targets, no_default) = selection(&lanes, &meta)?;
    let binaries = if let Some(manifest) = imported {
        if lanes.iter().any(|l| l.doc || l.implicit_doc) {
            return Err("cannot import rustdoc lanes".into());
        }
        if manifest.features != features || manifest.no_default != no_default {
            return Err("batch artifact feature selection differs".into());
        }
        let mut binaries = BTreeMap::new();
        for binary in manifest.binaries {
            let path = root.join(&binary.path);
            if binary.path.is_absolute()
                || !path.starts_with(root)
                || binary
                    .path
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                || !path.is_file()
            {
                return Err(
                    format!("missing or invalid batch artifact: {}", path.display()).into(),
                );
            }
            binaries.insert((binary.package, binary.target), path);
        }
        binaries
    } else if packages.is_empty() {
        // Explicit doctest-only units are built by rustdoc below. An empty
        // Cargo package selection here would compile workspace defaults.
        BTreeMap::new()
    } else {
        let (binaries, files) = compile(
            root, &lanes, &meta, &packages, &features, &targets, args.jobs,
        )?;
        if let Some(path) = &args.export {
            if lanes.iter().any(|l| l.doc || l.implicit_doc) {
                return Err("cannot export rustdoc lanes".into());
            }
            let manifest = BatchArtifact {
                root: root.to_path_buf(),
                metadata: meta.clone(),
                features,
                no_default,
                binaries: binaries
                    .iter()
                    .map(|((package, target), path)| {
                        Ok(ArtifactBinary {
                            package: package.clone(),
                            target: target.clone(),
                            path: path.strip_prefix(root)?.to_path_buf(),
                        })
                    })
                    .collect::<Result<Vec<_>>>()?,
            };
            let file = std::fs::File::create(root.join(path))?;
            let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
                file,
                flate2::Compression::fast(),
            ));
            let json = serde_json::to_vec(&manifest)?;
            let mut header = tar::Header::new_gnu();
            header.set_size(json.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive.append_data(&mut header, "target/test-batch.json", json.as_slice())?;
            for file in files {
                archive.append_path_with_name(&file, file.strip_prefix(root)?)?;
            }
            archive.into_inner()?.finish()?;
            return Ok(());
        }
        binaries
    };
    // Validate every requested executable even for --no-run consumers.
    for target in &targets {
        if !binaries.contains_key(target) {
            return Err(format!("missing test executable: {target:?}").into());
        }
    }
    if args.no_run {
        return Ok(());
    }
    let restricted = execution_targets.is_some();
    if let Some(selected) = execution_targets {
        for lane in &mut lanes {
            lane.targets.retain(|target| selected.contains(target));
            lane.implicit_doc = false;
        }
    }
    let mut red = Vec::new();
    for lane in &lanes {
        if lane.no_run {
            continue;
        }
        if lane.doc {
            // rustdoc has no --no-run mode; preserve its separate contract.
            let mut doc = crate::command::offline_cargo();
            doc.current_dir(&lane.record[2])
                .args(crate::command::cargo_replay_args(&lane.record[3..]));
            if let Some(jobs) = args.jobs {
                doc.args(["--jobs", &jobs.to_string()]);
            }
            if !doc.status()?.success() {
                red.push("doctest".to_owned());
            }
            continue;
        }
        if lane.targets.is_empty() {
            if restricted {
                continue;
            }
            return Err("lane selected no test targets".into());
        }
        for target in &lane.targets {
            let exe = binaries
                .get(target)
                .ok_or_else(|| format!("missing test executable: {target:?}"))?;
            let mut test = Command::new(exe);
            // Cargo runs each test at the package root, not the workspace root.
            let pkg = meta["packages"]
                .as_array()
                .ok_or("missing packages")?
                .iter()
                .find(|p| p["id"].as_str() == Some(&target.0))
                .ok_or("missing package")?;
            let manifest = Path::new(pkg["manifest_path"].as_str().ok_or("missing manifest")?);
            test.current_dir(manifest.parent().ok_or("missing package directory")?)
                .args(&lane.harness)
                .stdin(Stdio::null());
            for (key, value) in [
                ("RUST_TEST_THREADS", &lane.record[0]),
                ("RUST_MIN_STACK", &lane.record[1]),
            ] {
                if value.is_empty() {
                    test.env_remove(key);
                } else {
                    test.env(key, value);
                }
            }
            if pkg["name"] == "carrick-xtask" {
                // CI exports `RUSTC_WRAPPER` for compiler caching (#3716).
                // xtask's own fixture-policy unit tests inspect process env
                // (`fixtures/environment.rs` is a signed-fixture BUILD_INPUTS
                // file and stays untouched so `inputs_sha256` does not drift),
                // so clear `RUSTC_WRAPPER` only when executing xtask test
                // binaries while keeping it active during `compile()` above.
                test.env_remove("RUSTC_WRAPPER");
            }
            eprintln!("test-batch: run {test:?}");
            if pkg["name"] == "carrick-el1-linux" {
                if !crate::test_isolated::run_command(&mut test)? {
                    red.push(format!(
                        "{} {:?}: isolated tests failed",
                        exe.display(),
                        lane.harness
                    ));
                }
                continue;
            }
            let status = test.status()?;
            if !status.success() {
                red.push(format!("{} {:?}: {status}", exe.display(), lane.harness));
            }
        }
        if lane.implicit_doc {
            let mut doc = crate::command::offline_cargo();
            doc.current_dir(&lane.record[2])
                .args(crate::command::cargo_replay_args(&lane.record[3..]))
                .arg("--doc");
            if !doc.status()?.success() {
                red.push("implicit doctest".to_owned());
            }
        }
    }
    if !red.is_empty() {
        return Err(format!("red batch lanes: {}", red.join(", ")).into());
    }
    Ok(())
}

/// One compile unit's Cargo selection: packages, package-scoped features, test targets and
/// whether default features are off (shared by running and by `test-list`).
pub(crate) type Selection = (
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<(String, String)>,
    bool,
);

pub(crate) fn selection(lanes: &[Lane], meta: &Value) -> Result<Selection> {
    let mut packages = BTreeSet::new();
    let mut features = BTreeSet::new();
    let mut targets = BTreeSet::new();
    for lane in lanes.iter().filter(|l| !l.doc) {
        packages.extend(lane.packages.iter().cloned());
        targets.extend(lane.targets.iter().cloned());
        if !lane.no_default {
            for pkg in meta["packages"].as_array().ok_or("missing packages")? {
                let name = pkg["name"].as_str().ok_or("missing name")?;
                if lane.packages.contains(name) && pkg["features"].get("default").is_some() {
                    features.insert(format!("{name}/default"));
                }
            }
        }
        if lane.all_features {
            for pkg in meta["packages"].as_array().ok_or("missing packages")? {
                let name = pkg["name"].as_str().ok_or("missing name")?;
                if lane.packages.contains(name) {
                    for feature in pkg["features"]
                        .as_object()
                        .ok_or("missing features")?
                        .keys()
                    {
                        features.insert(format!("{name}/{feature}"));
                    }
                }
            }
        }
        // Bare features are package scoped before unifying the package set.
        for feature in &lane.features {
            if feature.contains('/') {
                features.insert(feature.clone());
            } else {
                for pkg in meta["packages"].as_array().ok_or("missing packages")? {
                    let name = pkg["name"].as_str().ok_or("missing name")?;
                    if lane.packages.contains(name) && pkg["features"].get(feature).is_some() {
                        features.insert(format!("{name}/{feature}"));
                    }
                }
            }
        }
    }
    let no_default = lanes.iter().any(|l| l.no_default);
    Ok((packages, features, targets, no_default))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct BatchArtifact {
    root: PathBuf,
    metadata: Value,
    features: BTreeSet<String>,
    no_default: bool,
    binaries: Vec<ArtifactBinary>,
}
#[derive(serde::Serialize, serde::Deserialize)]
struct ArtifactBinary {
    package: String,
    target: String,
    path: PathBuf,
}

pub(crate) type Binaries = BTreeMap<(String, String), PathBuf>;
pub(crate) fn compile(
    root: &Path,
    lanes: &[Lane],
    meta: &Value,
    packages: &BTreeSet<String>,
    features: &BTreeSet<String>,
    targets: &BTreeSet<(String, String)>,
    jobs: Option<usize>,
) -> Result<(Binaries, BTreeSet<PathBuf>)> {
    let mut cmd = crate::command::offline_cargo();
    let first = lanes.first().ok_or("missing lanes")?;
    let test_index = first
        .record
        .iter()
        .skip(3)
        .position(|s| s == "test")
        .ok_or("missing cargo test")?
        + 3;
    cmd.args(
        first.record[3..test_index]
            .iter()
            .filter(|arg| !matches!(arg.as_str(), "--locked" | "--offline" | "--frozen")),
    );
    for lane in lanes {
        let index = lane
            .record
            .iter()
            .skip(3)
            .position(|s| s == "test")
            .ok_or("missing cargo test")?
            + 3;
        if lane.record[3..index] != first.record[3..test_index] {
            return Err("batch lanes must share their Cargo configuration".into());
        }
        if lane.target_dir != first.target_dir {
            return Err("batch lanes must share their target directory".into());
        }
    }
    cmd.current_dir(root).args([
        "test",
        "--locked",
        "--no-run",
        "--message-format=json-render-diagnostics",
    ]);
    if let Some(jobs) = jobs {
        cmd.args(["--jobs", &jobs.to_string()]);
    }
    if lanes.iter().any(|l| l.no_default) {
        cmd.arg("--no-default-features");
    }
    if let Some(dir) = &first.target_dir {
        cmd.args(["--target-dir", dir]);
    }
    for package in packages {
        cmd.args(["-p", package]);
    }
    if !features.is_empty() {
        cmd.args([
            "--features",
            &features.iter().cloned().collect::<Vec<_>>().join(","),
        ]);
    }
    // Select only the union of requested target names, never signed/KVM extras.
    let mut selectors = BTreeSet::new();
    for pkg in meta["packages"].as_array().ok_or("missing packages")? {
        for target in pkg["targets"].as_array().ok_or("missing targets")? {
            let name = target["name"].as_str().ok_or("missing name")?;
            let id = pkg["id"].as_str().ok_or("missing id")?;
            if targets.contains(&(id.to_owned(), name.to_owned())) {
                let kind = target["kind"][0].as_str().ok_or("missing kind")?;
                match kind {
                    "lib" => {
                        selectors.insert(("--lib", String::new()));
                    }
                    "bin" => {
                        selectors.insert(("--bin", name.to_owned()));
                    }
                    "test" => {
                        selectors.insert(("--test", name.to_owned()));
                    }
                    _ => return Err(format!("unsupported target kind {kind}").into()),
                }
            }
        }
    }
    for (flag, name) in selectors {
        cmd.arg(flag);
        if !name.is_empty() {
            cmd.arg(name);
        }
    }
    eprintln!("test-batch: one compile for {} lanes: {cmd:?}", lanes.len());
    let mut child = cmd.stdout(Stdio::piped()).spawn()?;
    let stdout = child.stdout.take().ok_or("missing Cargo stdout")?;
    let mut files = BTreeSet::new();
    let mut binaries = BTreeMap::<(String, String), PathBuf>::new();
    for line in BufReader::new(stdout).lines() {
        let msg: Value = serde_json::from_str(&line?)?;
        if msg["reason"] == "compiler-message"
            && let Some(rendered) = msg["message"]["rendered"].as_str()
        {
            eprint!("{rendered}");
        }
        if msg["reason"] == "compiler-artifact"
            && let Some(exe) = msg["executable"].as_str()
        {
            // Cargo may preserve a symlinked CARGO_TARGET_DIR spelling (for
            // example macOS /var versus /private/var). Match the canonical root.
            files.insert(Path::new(exe).canonicalize()?);
        }
        if msg["reason"] == "compiler-artifact"
            && msg["profile"]["test"] == true
            && let Some(exe) = msg["executable"].as_str()
        {
            binaries.insert(
                (
                    msg["package_id"]
                        .as_str()
                        .ok_or("missing artifact package")?
                        .to_owned(),
                    msg["target"]["name"]
                        .as_str()
                        .ok_or("missing artifact name")?
                        .to_owned(),
                ),
                Path::new(exe).canonicalize()?,
            );
        }
    }
    if !child.wait()?.success() {
        return Err("batch compilation failed".into());
    }
    Ok((binaries, files))
}

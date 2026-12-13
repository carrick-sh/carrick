//! Check the shared CPL0 image rebuild input discovery and publication.
#![allow(clippy::expect_used)]

#[path = "../src/x86/image_inputs.rs"]
mod image_inputs;

use std::path::{Path, PathBuf};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn derive() -> image_inputs::KernelImageInputs {
    image_inputs::derive(&workspace()).expect("derive CPL0 image inputs")
}

#[test]
fn shared_build_dependency_publishes_the_derived_watch_list() {
    assert_eq!(
        carrick_cpl0_build_inputs::watch_list().expect("published CPL0 inputs"),
        derive().watch_list(&workspace()),
    );
}

#[test]
fn every_literal_include_of_the_image_is_a_watched_input() {
    let inputs = derive();
    assert!(
        inputs.unresolved.is_empty(),
        "include literals that resolve to no file escape the watch list: {:?}",
        inputs.unresolved
    );
    let watched = inputs.watch_list(&workspace());
    for (from, target) in &inputs.includes {
        assert!(
            inputs.covers(target) && watched.iter().any(|w| target.starts_with(w)),
            "{} includes {}, which build.rs does not watch",
            from.display(),
            target.display()
        );
    }
}

#[test]
fn carrick_x86_cpl0_sources_and_build_config_are_inputs() {
    let inputs = derive();
    let root = workspace();
    for file in [
        "crates/carrick-x86/src/cpl0_entry.rs",
        "crates/carrick-x86/src/cpl0_scheduler.rs",
        "crates/carrick-x86/src/cpl0_lifecycle.rs",
    ] {
        let path = root.join(file).canonicalize().expect("cpl0 source exists");
        assert!(
            inputs.external_files.contains(&path),
            "{file} is compiled into the image but is not a derived input"
        );
    }
    let watched = inputs.watch_list(&root);
    for file in image_inputs::WORKSPACE_INPUTS {
        assert!(
            watched.contains(&root.join(file)),
            "{file} configures the image build but is not watched"
        );
    }
    assert!(
        image_inputs::WORKSPACE_INPUTS.contains(&".cargo/config.toml"),
        "code-model=kernel lives in .cargo/config.toml"
    );
    // The original target-filtered closure plus the conservative host-only
    // carrick-el1-linux -> carrick-fatal edge, and the watch-only
    // carrick-el1-linux -> carrick-zeroed-pages edge: an optional, host-only
    // dependency enabled solely by `host-test`, which the image build never
    // compiles: `cargo tree -p carrick-x86-cpl0 -e normal,build --target all`
    // lists no carrick-zeroed-pages (0 matches; #2822).
    let packages = [
        "carrick-abi",
        "carrick-core",
        "carrick-core-abi",
        "carrick-el1",
        "carrick-el1-abi",
        "carrick-el1-control-abi",
        "carrick-el1-linux",
        "carrick-fatal",
        "carrick-fd-core",
        "carrick-guest-arch",
        "carrick-inotify-core",
        "carrick-mmu-core",
        "carrick-personality-api",
        "carrick-personality-linux",
        "carrick-pipe-core",
        "carrick-sched-core",
        "carrick-signal-core",
        "carrick-syscall-abi",
        "carrick-x86-carrier",
        "carrick-x86-cpl0",
        "carrick-zeroed-pages",
    ];
    assert_eq!(inputs.package_dirs.len(), packages.len());
    for package in packages {
        let dir = root
            .join("crates")
            .join(package)
            .canonicalize()
            .expect("crate dir");
        assert!(
            inputs.package_dirs.contains(&dir),
            "{package} is in the image's dependency closure but not watched"
        );
    }
}

#[test]
fn local_manifest_closure_needs_no_registry_or_lockfile() {
    let temp = tempfile::tempdir().expect("fixture root");
    let root = temp.path();
    std::fs::write(
        root.join("Cargo.toml"),
        r#"
[workspace.dependencies]
alias = { package = "shared", path = "crates/shared" }
"#,
    )
    .expect("workspace manifest");
    for (name, manifest) in [
        (
            "carrick-x86-cpl0",
            r#"
[dependencies]
alias.workspace = true
remote = "999.0"
optional = { path = "../optional", optional = true }
[target.'cfg(target_os = "none")'.build-dependencies]
builder = { path = "../builder" }
[dev-dependencies]
missing = { path = "../missing" }
"#,
        ),
        (
            "shared",
            "[dependencies]\ncycle = { path = '../carrick-x86-cpl0' }",
        ),
        ("optional", "[package]\nname = 'optional'"),
        ("builder", "[package]\nname = 'builder'"),
    ] {
        let dir = root.join("crates").join(name);
        std::fs::create_dir_all(&dir).expect("fixture crate");
        std::fs::write(dir.join("Cargo.toml"), manifest).expect("fixture manifest");
    }
    let inputs = image_inputs::derive(root).expect("file-only closure");
    let expected = ["carrick-x86-cpl0", "shared", "optional", "builder"]
        .into_iter()
        .map(|name| {
            root.join("crates")
                .join(name)
                .canonicalize()
                .expect("crate path")
        })
        .collect();
    assert_eq!(inputs.package_dirs, expected);
}

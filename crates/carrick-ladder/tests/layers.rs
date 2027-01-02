//! Which crate may depend on which: the table in `DESIGN.md` section 2, against `cargo metadata`.
#[cfg(carrick_planted)]
use carrick_ladder::mistakes;
use carrick_ladder::{
    apart::{Crates, LEFT, differs},
    programs::TargetArch,
    trees,
};
use carrick_wire::wrong;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::Command,
};

/// A crate, which of ours it may use, and which from outside. Whoever needs another adds it here, so
/// that a reviewer sees it.
type Row = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
);
/// Nothing from outside, for guest code and whatever else must stay portable.
const NONE: &[&str] = &[];
const CORE: &[&str] = &[
    "carrick-kernel",
    "carrick-mem",
    "carrick-sync",
    "carrick-arch",
    "carrick-wire",
];
const ENGINE: &[&str] = &["carrick-machine", "carrick-cpu-model", "carrick-wire"];
#[rustfmt::skip]
const TABLE: &[Row] = &[
    ("carrick-wire", &[], NONE),
    ("carrick-sync", &["carrick-wire"], NONE),
    ("carrick-arch", &["carrick-wire"], NONE),
    ("carrick-mem", &["carrick-sync", "carrick-arch", "carrick-wire"], NONE),
    ("carrick-kernel", &["carrick-mem", "carrick-sync", "carrick-arch", "carrick-wire"], NONE),
    ("carrick-cpu-x86", &["carrick-arch", "carrick-wire"], NONE),
    ("carrick-cpu-arm64", &["carrick-arch", "carrick-wire"], NONE),
    ("carrick-files", CORE, NONE),
    ("carrick-net", CORE, NONE),
    // A small personality for tests of the core, so it has none of Linux's.
    ("carrick-toy", &["carrick-files", "carrick-kernel", "carrick-mem", "carrick-sync", "carrick-arch", "carrick-wire",
        "carrick-cpu-x86", "carrick-cpu-arm64"], NONE),
    ("carrick-linux-abi", &["carrick-wire", "carrick-elf", "carrick-arch", "carrick-cpu-x86", "carrick-cpu-arm64"], NONE),
    ("carrick-guest-linux", &["carrick-linux-abi", "carrick-elf", "carrick-net", "carrick-files", "carrick-cpu-x86",
        "carrick-cpu-arm64", "carrick-kernel", "carrick-mem", "carrick-sync", "carrick-arch",
        "carrick-wire"], NONE),
    ("carrick-elf", &["carrick-wire"], NONE),
    ("carrick-machine", &["carrick-wire", "carrick-elf"], &["libc"]),
    // They look into a kernel from outside. No embedder needs them, so none gets them.
    ("carrick-inspect", &["carrick-elf", "carrick-machine", "carrick-wire"], &["addr2line", "gimli", "rustc-demangle", "sha2"]),
    ("carrick-look", &["carrick-inspect", "carrick-machine", "carrick-wire"], NONE),
    ("carrick-d", &["carrick-look", "carrick-inspect", "carrick-machine", "carrick-wire"], NONE),
    ("carrick-cpu-model", &["carrick-wire"], NONE),
    ("carrick-kvm", ENGINE, &["kvm-bindings", "kvm-ioctls", "libc"]),
    ("carrick-hvf", ENGINE, &["applevisor-sys", "libc"]),
    ("carrick-soft", ENGINE, &["libc"]),
    ("carrick-soft-x86", &["carrick-soft", "carrick-machine", "carrick-cpu-model", "carrick-wire"], &["iced-x86"]),
    // It asks Linux whether it answers for the host's ID registers: getauxval(3).
    ("carrick-soft-arm64", &["carrick-soft", "carrick-machine", "carrick-wire"], &["libc"]),
    ("carrick", &["carrick-machine", "carrick-kvm", "carrick-hvf", "carrick-soft",
        "carrick-soft-x86", "carrick-soft-arm64", "carrick-wire"], &["libc"]),
    ("carrick-pack", &["carrick-wire"], NONE),
    ("carrick-linux", &["carrick", "carrick-linux-abi", "carrick-pack", "carrick-wire"], NONE),
    ("carrick-oci", &["carrick-linux", "carrick-wire"], &["miniz_oxide", "rustls", "rustls-graviola", "rustls-native-certs", "serde",
        "serde_json", "sha2", "ureq"]),
    ("carrick-cli", &["carrick-oci", "carrick-linux"], NONE),
    // From `SLICES.md`: a kernel file, where a CPU and its personalities meet, and the bare guest
    // with its rows.
    ("carrick-kernel-linux", &["carrick-guest-linux", "carrick-kernel", "carrick-cpu-x86", "carrick-cpu-arm64"], NONE),
    ("carrick-bare", &["carrick-arch", "carrick-cpu-x86", "carrick-cpu-arm64", "carrick-machine",
        "carrick-kvm", "carrick-hvf", "carrick-wire"], NONE),
    // Only tests and lints use these. `loom` is our copy of somebody else's crate.
    ("carrick-frames", &["carrick-bare", "carrick-elf", "carrick-wire"], &["iced-x86"]),
    ("carrick-model", &["loom"], NONE),
    ("loom", &["carrick-wire"], &["cfg-if", "generator", "scoped-tls", "serde", "serde_json", "tracing",
        "tracing-subscriber"]),
];
/// What a feature of the first one brings in, for tests alone. [`no_kernel_file_has_the_model`] holds that.
const FOR_MODELS: (&str, &[&str]) = ("carrick-kernel", &["carrick-model", "loom"]);
/// The runner may use anything.
const ANYTHING: &str = "carrick-ladder";

/// What cargo says about the crates of the workspace.
fn packages() -> Vec<serde_json::Value> {
    let out = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version=1", "--no-deps", "--offline"])
        // Read now, not at build time: a shared target directory may hold another checkout's test.
        .current_dir(std::env::var("CARGO_MANIFEST_DIR").expect("run it with `cargo test`"))
        .output()
        .expect("run cargo metadata");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let all: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse it");
    all["packages"].as_array().expect("a list").clone()
}
/// The name of a package, or of what it depends on.
fn name(v: &serde_json::Value) -> String {
    v["name"].as_str().expect("a name").to_owned()
}
/// What each crate of the workspace links on any target, by name. Tests may use anything, so
/// dev-dependencies don't count.
fn links() -> BTreeMap<String, BTreeSet<String>> {
    let list = |v: &serde_json::Value| v.as_array().expect("a list").clone();
    packages()
        .iter()
        .map(|p| {
            let is_for_models = |d: &serde_json::Value| {
                let (krate, brings) = FOR_MODELS;
                d["optional"] == true && name(p) == krate && brings.contains(&&*name(d))
            };
            let used = list(&p["dependencies"])
                .into_iter()
                .filter(|d| d["kind"] != "dev" && !is_for_models(d));
            (name(p), used.map(|d| name(&d)).collect())
        })
        .collect()
}

/// Everything that breaks the table.
fn broken(links: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    let mut wrong = Vec::new();
    for (krate, used) in links.iter().filter(|(krate, _)| *krate != ANYTHING) {
        let Some((_, may, outside)) = TABLE.iter().find(|row| row.0 == krate) else {
            wrong.push(format!("{krate} isn't in the table"));
            continue;
        };
        for u in used {
            if !may.contains(&u.as_str()) && !outside.contains(&u.as_str()) {
                wrong.push(format!("{krate} may not use {u}"));
            }
        }
    }
    wrong
}

#[test]
fn layers() {
    let links = links();
    assert!(
        links.len() >= 7,
        "cargo metadata left crates out: {links:?}"
    );
    assert_eq!(broken(&links), Vec::<String>::new());
}

/// The kernel that ships is built without the feature `model`, which is for tests: its models are a machine of their own, on the
/// standard library. This asks cargo about the very package that `carrick-linux` builds, for both CPUs.
#[test]
fn no_kernel_file_has_the_model() {
    for arch in TargetArch::ALL {
        let mut cargo = Command::new(env!("CARGO"));
        cargo
            .args(["tree", "--offline", "--locked", "--prefix=none"])
            .args(["--package=carrick-kernel-linux", "--edges=normal,features"])
            .args(["--target", arch.triple()])
            .current_dir(std::env::var("CARGO_MANIFEST_DIR").expect("run it with `cargo test`"));
        if wrong!(TheKernelFileHasTheModel) {
            cargo.arg("--features=carrick-kernel/model");
        }
        let out = cargo.output().expect("run cargo tree");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{said}");
        let tree = String::from_utf8_lossy(&out.stdout);
        let has = |what: &str| tree.lines().any(|line| line.starts_with(what));
        assert!(has("carrick-kernel v"), "the tree has no kernel: {tree}");
        let (krate, brings) = FOR_MODELS;
        for what in brings {
            assert!(
                !has(&format!("{what} v")),
                "the kernel file for {} is built with {what}, which is for tests",
                arch.name()
            )
        }
        assert!(
            !has(&format!("{krate} feature \"model\"")),
            "the kernel file for {} is built with the feature `model`",
            arch.name()
        )
    }
}

/// Tests too, unlike [`layers`]. So the core can be tested without any personality of ours.
#[test]
fn the_core_names_no_linux() {
    let here = std::env::var("CARGO_MANIFEST_DIR").expect("run it with `cargo test`");
    let root = Path::new(&here).join("../..");
    let crates = Crates::read(&root).expect("our crates");
    let found = crates.names_linux(&root).expect("their files");
    let wrong = differs(&found, LEFT);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"))
}

/// `DESIGN.md` 4.11, rule 8: whoever has a file asks what its tree can do. A question for the kind would have to be answered anew, in each such
/// place, for each kind that comes: a tree in memory, a container's root, a folder of the host's.
#[test]
fn nobody_asks_which_kind_a_tree_is() {
    let here = std::env::var("CARGO_MANIFEST_DIR").expect("run it with `cargo test`");
    let found = trees::ask_for_a_kind(&Path::new(&here).join("..")).expect("our files");
    assert!(
        found.is_empty(),
        "ask what the tree `can` do instead, or add a line to `Can`: {found:?}"
    )
}

/// Every feature of our crates, and what it switches on. Whoever needs another adds it here, so that a reviewer sees it. The test
/// [`a_feature_changes_no_kernel`] looks for `model` by its name, so a second feature would get past it (#5442).
const FEATURES: &[&str] = &[
    "carrick-cpu-arm64: programs = []",
    "carrick-cpu-x86: programs = []",
    r#"carrick-kernel: model = ["dep:carrick-model","dep:loom"]"#,
];
#[test]
fn features_are_all_known() {
    let mut found = Vec::new();
    // `loom` stands in for the crate of that name, and has its features.
    for p in packages().iter().filter(|p| name(p) != "loom") {
        for (feature, on) in p["features"].as_object().expect("its features") {
            found.push(format!("{}: {feature} = {on}", name(p)))
        }
    }
    if wrong!(AFeatureThatNobodyKnows) {
        found.push("carrick-kernel: few = []".to_owned())
    }
    found.sort();
    assert_eq!(found, FEATURES, "a feature that nobody has looked at")
}

/// The feature `model` adds the models, and changes nothing else. Cargo switches it on for all that it builds together, so otherwise the
/// tests beside the models would run another kernel than the one that ships (#5442).
#[test]
fn a_feature_changes_no_kernel() {
    let here = std::env::var("CARGO_MANIFEST_DIR").expect("run it with `cargo test`");
    let root = Path::new(&here).join("../..");
    let crates = Crates::read(&root).expect("our crates");
    let ask = crates.ask_for_the_models(&root).expect("their files");
    assert!(
        ask.is_empty(),
        "something there hangs on the feature `model`. Let the models' machine say it, as with `Sys::TOLD_AT_ONCE`: {ask:?}"
    )
}

#[test]
fn layers_catches_each_mistake() {
    let one = |krate: &str, uses: &str| {
        broken(&BTreeMap::from([(
            krate.to_owned(),
            BTreeSet::from([uses.to_owned()]),
        )]))
    };
    assert_eq!(
        one("carrick-wire", "carrick-sync"),
        ["carrick-wire may not use carrick-sync"]
    );
    assert_eq!(one("carrick-mem", "libc"), ["carrick-mem may not use libc"]);
    assert_eq!(
        one("carrick-kvm", "carrick-ladder"),
        ["carrick-kvm may not use carrick-ladder"]
    );
    assert_eq!(
        one("carrick-new", "libc"),
        ["carrick-new isn't in the table"]
    );
    assert_eq!(
        one("carrick-machine", "kvm-ioctls"),
        ["carrick-machine may not use kvm-ioctls"]
    );
    assert_eq!(one("carrick-kvm", "kvm-ioctls"), [""; 0]);
    // Whoever embeds a machine and pulls no images never compiles what pulls them.
    for krate in ["carrick", "carrick-linux"] {
        assert_eq!(
            one(krate, "carrick-oci"),
            [format!("{krate} may not use carrick-oci")]
        );
    }
}

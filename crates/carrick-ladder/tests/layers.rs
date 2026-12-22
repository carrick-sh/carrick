//! Which crate may depend on which: the table in `DESIGN.md` section 2, against `cargo metadata`.
use std::{
    collections::{BTreeMap, BTreeSet},
    process::Command,
};

/// A crate, the crates it may use, and whether it may use any from outside this workspace.
type Row = (&'static str, &'static [&'static str], bool);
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
    ("carrick-wire", &[], false),
    ("carrick-sync", &[], false),
    ("carrick-arch", &["carrick-wire"], false),
    ("carrick-mem", &["carrick-sync", "carrick-arch", "carrick-wire"], false),
    ("carrick-kernel", &["carrick-mem", "carrick-sync", "carrick-arch", "carrick-wire"], false),
    ("carrick-cpu-x86", &["carrick-arch", "carrick-wire"], false),
    ("carrick-cpu-arm64", &["carrick-arch", "carrick-wire"], false),
    ("carrick-files", CORE, false),
    ("carrick-net", CORE, false),
    ("carrick-linux-abi", &["carrick-arch", "carrick-cpu-x86", "carrick-cpu-arm64"], false),
    ("carrick-guest-linux", &["carrick-linux-abi", "carrick-net", "carrick-files", "carrick-cpu-x86",
        "carrick-cpu-arm64", "carrick-kernel", "carrick-mem", "carrick-sync", "carrick-arch",
        "carrick-wire"], false),
    ("carrick-machine", &["carrick-wire"], true),
    ("carrick-cpu-model", &[], false),
    ("carrick-kvm", ENGINE, true),
    ("carrick-hvf", ENGINE, true),
    ("carrick-soft", ENGINE, true),
    ("carrick-soft-x86", &["carrick-soft", "carrick-machine", "carrick-cpu-model"], true),
    ("carrick-soft-arm64", &["carrick-soft", "carrick-machine", "carrick-cpu-model"], true),
    ("carrick", &["carrick-machine", "carrick-kvm", "carrick-hvf", "carrick-soft",
        "carrick-soft-x86", "carrick-soft-arm64", "carrick-wire"], true),
    ("carrick-linux", &["carrick", "carrick-linux-abi"], true),
    ("carrick-oci", &["carrick-linux"], true),
    ("carrick-cli", &["carrick-oci", "carrick-linux"], true),
    // From `SLICES.md`: a kernel file, where a CPU and its personalities meet, and the bare guest
    // with its rows.
    ("carrick-kernel-linux", &["carrick-guest-linux", "carrick-kernel", "carrick-cpu-x86",
        "carrick-cpu-arm64", "carrick-wire"], false),
    ("carrick-bare", &["carrick-arch", "carrick-cpu-x86", "carrick-cpu-arm64", "carrick-machine",
        "carrick-kvm", "carrick-hvf", "carrick-wire"], true),
];
/// The runner may use anything.
const ANYTHING: &str = "carrick-ladder";

/// What each crate of the workspace links, by name. Tests may use anything, so they don't count.
fn links() -> BTreeMap<String, BTreeSet<String>> {
    let out = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version=1", "--no-deps", "--offline"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run cargo metadata");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let all: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse it");
    let list = |v: &serde_json::Value| v.as_array().expect("a list").clone();
    let name = |v: &serde_json::Value| v["name"].as_str().expect("a name").to_owned();
    list(&all["packages"])
        .iter()
        .map(|p| {
            let used = list(&p["dependencies"])
                .into_iter()
                .filter(|d| d["kind"] != "dev");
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
            let ours = u == ANYTHING || TABLE.iter().any(|row| row.0 == u);
            if !may.contains(&u.as_str()) && (ours || !outside) {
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

#[test]
fn layers_catches_each_mistake() {
    let one = |krate: &str, uses: &str| {
        broken(&BTreeMap::from([(
            krate.to_owned(),
            BTreeSet::from([uses.to_owned()]),
        )]))
    };
    assert_eq!(
        one("carrick-sync", "carrick-wire"),
        ["carrick-sync may not use carrick-wire"]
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
    assert_eq!(one("carrick-kvm", "kvm-ioctls"), [""; 0]);
}

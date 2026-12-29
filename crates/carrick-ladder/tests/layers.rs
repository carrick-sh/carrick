//! Which crate may depend on which: the table in `DESIGN.md` section 2, against `cargo metadata`.
use carrick_ladder::apart::{Crates, LEFT, differs};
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
    ("carrick-linux-abi", &["carrick-wire", "carrick-elf", "carrick-arch", "carrick-cpu-x86", "carrick-cpu-arm64"], NONE),
    ("carrick-guest-linux", &["carrick-linux-abi", "carrick-elf", "carrick-net", "carrick-files", "carrick-cpu-x86",
        "carrick-cpu-arm64", "carrick-kernel", "carrick-mem", "carrick-sync", "carrick-arch",
        "carrick-wire"], NONE),
    ("carrick-elf", &["carrick-wire"], NONE),
    ("carrick-machine", &["carrick-wire", "carrick-elf"], &["libc"]),
    // They look into a kernel from outside. No embedder needs them, so none gets them.
    ("carrick-inspect", &["carrick-elf", "carrick-machine", "carrick-wire"], &["addr2line", "gimli", "rustc-demangle", "sha2"]),
    ("carrick-look", &["carrick-inspect", "carrick-machine", "carrick-wire"], NONE),
    ("carrick-d", &["carrick-elf", "carrick-look", "carrick-inspect", "carrick-machine", "carrick-wire"], NONE),
    ("carrick-cpu-model", &["carrick-wire"], NONE),
    ("carrick-kvm", ENGINE, &["kvm-bindings", "kvm-ioctls", "libc"]),
    ("carrick-hvf", ENGINE, &["applevisor-sys", "libc"]),
    ("carrick-soft", ENGINE, &["libc"]),
    ("carrick-soft-x86", &["carrick-soft", "carrick-machine", "carrick-cpu-model", "carrick-wire"], &["iced-x86"]),
    // It asks Linux whether it answers for the host's ID registers: getauxval(3).
    ("carrick-soft-arm64", &["carrick-soft", "carrick-machine", "carrick-wire"], &["libc"]),
    ("carrick", &["carrick-machine", "carrick-kvm", "carrick-hvf", "carrick-soft",
        "carrick-soft-x86", "carrick-soft-arm64", "carrick-wire"], &["libc"]),
    ("carrick-linux", &["carrick", "carrick-linux-abi", "carrick-wire"], NONE),
    ("carrick-oci", &["carrick-linux", "carrick-wire"], &["miniz_oxide", "rustls", "rustls-graviola", "rustls-native-certs", "serde",
        "serde_json", "sha2", "ureq"]),
    ("carrick-cli", &["carrick-oci", "carrick-linux"], NONE),
    // From `SLICES.md`: a kernel file, where a CPU and its personalities meet, and the bare guest
    // with its rows.
    ("carrick-kernel-linux", &["carrick-guest-linux", "carrick-kernel", "carrick-linux-abi",
        "carrick-cpu-x86", "carrick-cpu-arm64", "carrick-wire"], NONE),
    ("carrick-bare", &["carrick-arch", "carrick-cpu-x86", "carrick-cpu-arm64", "carrick-machine",
        "carrick-kvm", "carrick-hvf", "carrick-wire"], NONE),
    // Only tests use these two. `loom` is our copy of somebody else's crate.
    ("carrick-model", &["loom"], NONE),
    ("loom", &["carrick-wire"], &["cfg-if", "generator", "scoped-tls", "serde", "serde_json", "tracing",
        "tracing-subscriber"]),
];
/// The runner may use anything.
const ANYTHING: &str = "carrick-ladder";

/// What each crate of the workspace links on any target, by name. Tests may use anything, so
/// dev-dependencies don't count.
fn links() -> BTreeMap<String, BTreeSet<String>> {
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

//! `carrick-xtask neutral-debt` driven as the gate runs it: the real binary,
//! a real git base, and a head that injects one new piece of debt (#3734).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

const POLICY: &str = r#"{
  "schema": 1,
  "personality_crates": ["carrick-personality-linux"],
  "personality_binders": ["carrick-binder"],
  "backend_crates": ["carrick-vmm-x"]
}"#;

const MOVES: &str = "scripts/migrate/authority-moves.json";

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Carrick Test")
        .env("GIT_AUTHOR_EMAIL", "test@carrick.sh")
        .env("GIT_COMMITTER_NAME", "Carrick Test")
        .env("GIT_COMMITTER_EMAIL", "test@carrick.sh")
        .output()
        .expect("git");
    assert!(output.status.success(), "git {args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

struct Fixture {
    directory: tempfile::TempDir,
    base: String,
}

fn manifest(name: &str, tables: &str) -> String {
    format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n{tables}")
}

impl Fixture {
    /// A base with one clean neutral crate and one of each kind of old debt.
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let fixture = Self {
            directory,
            base: String::new(),
        };
        fixture.write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\"]\n[workspace.dependencies]\n\
             linux-alias = { path = \"crates/carrick-personality-linux\", package = \"carrick-personality-linux\" }\n",
        );
        fixture.write("scripts/migrate/neutral-debt-policy.json", POLICY);
        for (name, tables, source) in [
            (
                "carrick-personality-linux",
                "",
                "pub struct A; pub struct B;\n",
            ),
            ("carrick-neutral", "", "pub fn neutral() {}\n"),
            (
                "carrick-debtor",
                "[dependencies]\ncarrick-personality-linux = { path = \"../carrick-personality-linux\" }\n",
                "use carrick_personality_linux::{A, B};\n\
                 #[cfg(target_arch = \"x86_64\")]\npub fn x86_entry() {}\n",
            ),
            (
                "carrick-binder",
                "[dependencies]\ncarrick-personality-linux = { path = \"../carrick-personality-linux\" }\n",
                "pub use carrick_personality_linux::A;\n",
            ),
            (
                "carrick-devonly",
                "[dev-dependencies]\ncarrick-personality-linux = { path = \"../carrick-personality-linux\" }\n",
                "pub fn quiet() {}\n",
            ),
            (
                "carrick-vmm-x",
                "",
                "#[cfg(target_arch = \"aarch64\")]\npub fn kvm_entry() {}\n",
            ),
        ] {
            fixture.write(
                &format!("crates/{name}/Cargo.toml"),
                &manifest(name, tables),
            );
            fixture.write(&format!("crates/{name}/src/lib.rs"), source);
        }
        git(fixture.path(), &["init", "-q"]);
        let base = fixture.commit();
        Self { base, ..fixture }
    }

    fn path(&self) -> &Path {
        self.directory.path()
    }

    fn file(&self, relative: &str) -> PathBuf {
        self.path().join(relative)
    }

    fn write(&self, relative: &str, text: &str) {
        let path = self.file(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn append(&self, relative: &str, text: &str) {
        let old = std::fs::read_to_string(self.file(relative)).unwrap_or_default();
        self.write(relative, &format!("{old}{text}"));
    }

    fn commit(&self) -> String {
        git(self.path(), &["add", "."]);
        git(
            self.path(),
            &["commit", "-q", "--allow-empty", "-m", "step"],
        );
        git(self.path(), &["rev-parse", "HEAD"])
    }

    /// Run the ratchet against `base`; the verdict and everything printed.
    fn check_from(&self, base: &str) -> (bool, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .arg("--root")
            .arg(self.path())
            .args(["neutral-debt", "--base", base])
            .env_remove("CARRICK_AUTHORITY_BASE")
            .output()
            .unwrap();
        (
            output.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
        )
    }

    fn check(&self) -> (bool, String) {
        self.commit();
        self.check_from(&self.base)
    }

    fn list(&self) -> Vec<String> {
        let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .arg("--root")
            .arg(self.path())
            .args(["neutral-debt", "--list"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// One head per case: the edit must be refused, naming exactly `expected`.
fn refused(case: &str, edit: impl FnOnce(&Fixture), expected: &[&str]) {
    let fixture = Fixture::new();
    edit(&fixture);
    let (passed, output) = fixture.check();
    assert!(!passed, "{case}: must be refused\n{output}");
    for line in expected {
        assert!(output.contains(line), "{case}: missing `{line}`\n{output}");
    }
}

fn admitted(case: &str, edit: impl FnOnce(&Fixture)) {
    let fixture = Fixture::new();
    edit(&fixture);
    let (passed, output) = fixture.check();
    assert!(passed, "{case}: must pass\n{output}");
    assert!(
        output.contains("neutral debt PR-base ratchet passed"),
        "{case}: {output}"
    );
}

const NEUTRAL_MANIFEST: &str = "crates/carrick-neutral/Cargo.toml";
const NEUTRAL_SOURCE: &str = "crates/carrick-neutral/src/lib.rs";
const LINUX: &str = "{ path = \"../carrick-personality-linux\" }";

#[test]
fn the_census_counts_the_base_debt_exactly() {
    let fixture = Fixture::new();
    assert_eq!(
        fixture.list(),
        [
            "personality_edge carrick-debtor 1",
            "personality_edge carrick-devonly 1",
            "personality_reach carrick-debtor 1",
            "personality_reach carrick-devonly 1",
            "personality_ref carrick-debtor 2",
            "backend_cfg carrick-debtor 1",
            "backend_item carrick-debtor 1",
            "personality_side carrick-binder 1",
            "personality_side carrick-personality-linux 1",
            "backend_side carrick-vmm-x 1",
        ]
    );
}

#[test]
fn old_debt_passes_and_may_fall() {
    admitted("unchanged", |_| {});
    admitted("retired", |fixture| {
        fixture.write("crates/carrick-debtor/src/lib.rs", "pub fn clean() {}\n");
        fixture.write(
            "crates/carrick-debtor/Cargo.toml",
            &manifest("carrick-debtor", ""),
        );
    });
}

#[test]
fn a_new_personality_edge_of_any_kind_is_refused() {
    let edge = ["personality_edge for carrick-neutral: 0 -> 1"];
    for (case, tables) in [
        ("normal", format!("[dependencies]\ncarrick-personality-linux = {LINUX}\n")),
        ("dev", format!("[dev-dependencies]\ncarrick-personality-linux = {LINUX}\n")),
        ("build", format!("[build-dependencies]\ncarrick-personality-linux = {LINUX}\n")),
        (
            "target table",
            format!(
                "[target.'cfg(target_os = \"linux\")'.dependencies]\ncarrick-personality-linux = {LINUX}\n"
            ),
        ),
        (
            "renamed",
            "[dependencies]\nplain = { path = \"../carrick-personality-linux\", package = \"carrick-personality-linux\" }\n"
                .to_owned(),
        ),
        (
            "workspace alias",
            "[dependencies]\nlinux-alias = { workspace = true }\n".to_owned(),
        ),
        (
            "out of tree",
            "[dependencies]\nacme-personality-plan9 = { path = \"../../../elsewhere\" }\n".to_owned(),
        ),
    ] {
        refused(
            case,
            |fixture| fixture.append(NEUTRAL_MANIFEST, &tables),
            &edge,
        );
    }
    // The neutral API crate is named like a personality and is not one.
    admitted("neutral api", |fixture| {
        fixture.append(
            NEUTRAL_MANIFEST,
            "[dependencies]\ncarrick-personality-api = { path = \"../carrick-personality-api\" }\n",
        );
    });
    // A second kind of edge on a crate that already has one still counts.
    refused(
        "second edge",
        |fixture| {
            fixture.append(
                "crates/carrick-debtor/Cargo.toml",
                &format!("[dev-dependencies]\ncarrick-personality-linux = {LINUX}\n"),
            );
        },
        &["personality_edge for carrick-debtor: 1 -> 2"],
    );
}

#[test]
fn reaching_the_personality_through_another_crate_is_refused() {
    for through in ["carrick-binder", "carrick-debtor"] {
        let fixture = Fixture::new();
        fixture.append(
            NEUTRAL_MANIFEST,
            &format!("[dependencies]\n{through} = {{ path = \"../{through}\" }}\n"),
        );
        let (passed, output) = fixture.check();
        assert!(!passed, "{through}: {output}");
        assert!(
            output.contains("personality_reach for carrick-neutral: 0 -> 1"),
            "{output}"
        );
        assert!(
            !output.contains("personality_edge"),
            "no direct edge: {output}"
        );
    }
    // A dependency's dev edge is not shipped to its dependents.
    admitted("dev edge of a dependency", |fixture| {
        fixture.append(
            NEUTRAL_MANIFEST,
            "[dependencies]\ncarrick-devonly = { path = \"../carrick-devonly\" }\n",
        );
    });
}

#[test]
fn a_new_personality_reference_is_refused() {
    let debtor = "crates/carrick-debtor/src/lib.rs";
    for (case, file, text, expected) in [
        (
            "path",
            debtor,
            "pub type C = carrick_personality_linux::A;\n",
            "2 -> 3",
        ),
        (
            "use leaves",
            debtor,
            "mod m { use carrick_personality_linux::{A, B}; }\n",
            "2 -> 4",
        ),
        (
            "nested leaves",
            debtor,
            "mod m { use carrick_personality_linux::x::{A, y::{B, C}, z::*}; }\n",
            "2 -> 6",
        ),
        (
            "macro body",
            debtor,
            "macro_rules! m { () => { carrick_personality_linux::A }; }\n",
            "2 -> 3",
        ),
        (
            "test file",
            "crates/carrick-debtor/tests/t.rs",
            "use carrick_personality_linux::A;\n",
            "2 -> 3",
        ),
        (
            "inline test module",
            debtor,
            "#[cfg(test)]\nmod tests { use carrick_personality_linux::A; }\n",
            "2 -> 3",
        ),
    ] {
        refused(
            case,
            |fixture| fixture.append(file, text),
            &[&format!("personality_ref for carrick-debtor: {expected}")],
        );
    }
    // A file-local alias of the crate or one of its modules is still the
    // personality, so growth cannot hide behind one import.
    refused(
        "crate alias",
        |fixture| {
            fixture.append(
                debtor,
                "use carrick_personality_linux as p;\npub type C = (p::A, p::B);\n",
            );
        },
        &["personality_ref for carrick-debtor: 2 -> 5"],
    );
    refused(
        "module alias",
        |fixture| {
            fixture.append(
                debtor,
                "use carrick_personality_linux::mm as m;\npub type C = m::A;\n",
            );
        },
        &["personality_ref for carrick-debtor: 2 -> 4"],
    );
    // A directory's name does not take a file out of the census.
    refused(
        "fixtures directory",
        |fixture| {
            fixture.write(
                "crates/carrick-debtor/src/fixtures/more.rs",
                "use carrick_personality_linux::A;\n",
            );
        },
        &["personality_ref for carrick-debtor: 2 -> 3"],
    );
    // A local rename of the dependency is still the personality.
    refused(
        "alias",
        |fixture| {
            fixture.append(
                NEUTRAL_MANIFEST,
                "[dependencies]\nlinux-alias = { workspace = true }\n",
            );
            fixture.append(NEUTRAL_SOURCE, "pub use linux_alias::A;\n");
        },
        &["personality_ref for carrick-neutral: 0 -> 1"],
    );
    admitted("prose and strings", |fixture| {
        fixture.append(
            debtor,
            "// carrick_personality_linux::A\npub const N: &str = \"carrick_personality_linux\";\n",
        );
    });
    admitted("binder", |fixture| {
        fixture.append(
            "crates/carrick-binder/src/lib.rs",
            "pub use carrick_personality_linux::B;\n",
        );
    });
}

#[test]
fn a_new_backend_arm_in_a_neutral_crate_is_refused() {
    let cfg = "backend_cfg for carrick-neutral: 0 -> 1";
    let item = "backend_item for carrick-neutral: 0 -> 1";
    for (case, text, expected) in [
        (
            "cfg attribute",
            "#[cfg(target_arch = \"x86_64\")]\npub fn only() {}\n",
            cfg,
        ),
        (
            "nested predicate",
            "#[cfg(all(unix, not(target_arch = \"aarch64\")))]\npub fn only() {}\n",
            cfg,
        ),
        (
            "soft feature",
            "#[cfg(feature = \"soft-a64\")]\npub fn only() {}\n",
            cfg,
        ),
        (
            "backend feature",
            "#[cfg(feature = \"kvm-pool\")]\npub fn only() {}\n",
            cfg,
        ),
        (
            "cfg_attr",
            "#[cfg_attr(target_arch = \"aarch64\", inline)]\npub fn hinted() {}\n",
            cfg,
        ),
        (
            "cfg macro",
            "pub fn pick() -> bool { cfg!(target_arch = \"x86_64\") }\n",
            cfg,
        ),
        (
            "macro body",
            "macro_rules! m { () => { #[cfg(target_arch = \"x86_64\")] fn only() {} }; }\n",
            cfg,
        ),
        // `not(test)` is production code, so it is not a test exemption.
        (
            "not test",
            "#[cfg(not(test))]\nmod live { #[cfg(target_arch = \"x86_64\")] fn only() {} }\n",
            cfg,
        ),
        ("function", "pub fn x86_setup() {}\n", item),
        ("module", "mod kvm_wait {}\n", item),
        ("type", "pub struct Aarch64Frame;\n", item),
        ("camel word", "pub enum SoftcpuLane {}\n", item),
        ("acronym", "pub struct KVMSlot;\n", item),
        ("static", "static mut HVF_SLOT: u8 = 0;\n", item),
    ] {
        refused(
            case,
            |fixture| fixture.append(NEUTRAL_SOURCE, text),
            &[expected],
        );
    }
    for (case, file, text) in [
        (
            "inline test module",
            NEUTRAL_SOURCE,
            "#[cfg(test)]\nmod tests { #[cfg(target_arch = \"x86_64\")] fn x86_case() {} }\npub fn after() {}\n",
        ),
        (
            "test function",
            NEUTRAL_SOURCE,
            "#[test]\nfn x86_case() { let _ = cfg!(target_arch = \"x86_64\"); }\n",
        ),
        (
            "test file",
            "crates/carrick-neutral/tests/t.rs",
            "#[cfg(target_arch = \"x86_64\")]\nfn x86_case() {}\n",
        ),
        (
            "host os",
            NEUTRAL_SOURCE,
            "#[cfg(target_os = \"linux\")]\npub fn only() {}\n",
        ),
        (
            "plain feature",
            NEUTRAL_SOURCE,
            "#[cfg(feature = \"std\")]\npub fn only() {}\n",
        ),
        (
            "near miss names",
            NEUTRAL_SOURCE,
            "pub fn soft_limit() {}\npub fn data64() {}\npub struct Alarm;\n",
        ),
        (
            "backend crate",
            "crates/carrick-vmm-x/src/lib.rs",
            "#[cfg(target_arch = \"x86_64\")]\npub fn x86_entry() {}\n",
        ),
    ] {
        admitted(case, |fixture| fixture.append(file, text));
    }
    // Only Cargo's own top-level example and bench targets are test code.
    refused(
        "examples module in src",
        |fixture| {
            fixture.write(
                "crates/carrick-neutral/src/examples/arm.rs",
                "#[cfg(target_arch = \"aarch64\")]\npub fn only() {}\n",
            );
        },
        &[cfg],
    );
    admitted("example target", |fixture| {
        fixture.write(
            "crates/carrick-neutral/examples/arm.rs",
            "#[cfg(target_arch = \"aarch64\")]\nfn main() {}\n",
        );
    });
    // The item after a test-only item is production again.
    refused(
        "after a test item",
        |fixture| {
            fixture.append(
                NEUTRAL_SOURCE,
                "#[cfg(test)]\nmod tests {}\n#[cfg(target_arch = \"x86_64\")]\npub fn only() {}\n",
            );
        },
        &[cfg],
    );
}

#[test]
fn reclassifying_a_crate_out_of_the_census_is_refused() {
    for (list, family) in [
        ("personality_binders", "personality_side"),
        ("personality_crates", "personality_side"),
        ("backend_crates", "backend_side"),
    ] {
        refused(
            list,
            |fixture| {
                let mut policy: serde_json::Value = serde_json::from_str(POLICY).unwrap();
                policy[list]
                    .as_array_mut()
                    .unwrap()
                    .push("carrick-debtor".into());
                fixture.write(
                    "scripts/migrate/neutral-debt-policy.json",
                    &policy.to_string(),
                );
            },
            &[&format!("{family} for carrick-debtor: 0 -> 1")],
        );
    }
    // A crate that is a personality by name alone is exempt without being
    // listed, so its arrival is a rise of the personality side as well.
    refused(
        "a new crate named like a personality",
        |fixture| {
            fixture.write(
                "crates/carrick-personality-glue/Cargo.toml",
                &manifest(
                    "carrick-personality-glue",
                    &format!("[dependencies]\ncarrick-personality-linux = {LINUX}\n"),
                ),
            );
            fixture.write(
                "crates/carrick-personality-glue/src/lib.rs",
                "pub use carrick_personality_linux::A;\n",
            );
        },
        &["personality_side for carrick-personality-glue: 0 -> 1"],
    );
}

fn moves(entries: &[(&str, &str, u64, &str, u32)]) -> String {
    let entries: Vec<_> = entries
        .iter()
        .map(|(family, name, ceiling, reason, issue)| {
            serde_json::json!({
                "family": family, "crate_name": name, "ceiling": ceiling,
                "reason": reason, "issue": issue,
            })
        })
        .collect();
    serde_json::json!({ "schema": 1, "neutral_debt_admissions": entries }).to_string()
}

const REASON: &str = "the seam this needs lands with the linked cut";

fn add_edge(fixture: &Fixture) {
    fixture.append(
        NEUTRAL_MANIFEST,
        &format!("[dependencies]\ncarrick-personality-linux = {LINUX}\n"),
    );
}

#[test]
fn a_recorded_admission_admits_exactly_its_counter() {
    let both = [
        ("personality_edge", "carrick-neutral", 1, REASON, 3734),
        ("personality_reach", "carrick-neutral", 1, REASON, 3734),
    ];
    admitted("edge and reach admitted", |fixture| {
        add_edge(fixture);
        fixture.write(MOVES, &moves(&both));
    });
    // The edge's admission does not cover the reach it brings, nor a
    // reference, nor another crate.
    refused(
        "edge only",
        |fixture| {
            add_edge(fixture);
            fixture.write(MOVES, &moves(&both[..1]));
        },
        &["personality_reach for carrick-neutral: 0 -> 1"],
    );
    refused(
        "unadmitted reference",
        |fixture| {
            add_edge(fixture);
            fixture.append(NEUTRAL_SOURCE, "pub use carrick_personality_linux::A;\n");
            fixture.write(MOVES, &moves(&both));
        },
        &["personality_ref for carrick-neutral: 0 -> 1"],
    );
    refused(
        "over the ceiling",
        |fixture| {
            fixture.append(
                "crates/carrick-debtor/src/lib.rs",
                "pub type C = (carrick_personality_linux::A, carrick_personality_linux::B);\n",
            );
            fixture.write(
                MOVES,
                &moves(&[("personality_ref", "carrick-debtor", 3, REASON, 3734)]),
            );
        },
        &["stale neutral debt admission", "2 -> 4"],
    );
    refused(
        "another crate's admission",
        |fixture| {
            add_edge(fixture);
            fixture.write(
                MOVES,
                &moves(&[("personality_edge", "carrick-debtor", 2, REASON, 3734)]),
            );
        },
        &["stale neutral debt admission"],
    );
}

#[test]
fn an_admission_without_a_reason_or_a_retiring_issue_is_refused() {
    for (case, entry, expected) in [
        (
            "no reason",
            ("personality_edge", "carrick-neutral", 1, "", 3734),
            "needs a crate",
        ),
        (
            "token reason",
            ("personality_edge", "carrick-neutral", 1, "needed", 3734),
            "needs a crate",
        ),
        (
            "no issue",
            ("personality_edge", "carrick-neutral", 1, REASON, 0),
            "needs a crate",
        ),
        (
            "no ceiling",
            ("personality_edge", "carrick-neutral", 0, REASON, 3734),
            "needs a crate",
        ),
        (
            "no crate",
            ("personality_edge", "", 1, REASON, 3734),
            "needs a crate",
        ),
        (
            "unknown family",
            ("personality", "carrick-neutral", 1, REASON, 3734),
            "names no family",
        ),
    ] {
        refused(
            case,
            |fixture| {
                add_edge(fixture);
                fixture.write(
                    MOVES,
                    &moves(&[
                        entry,
                        ("personality_reach", "carrick-neutral", 1, REASON, 3734),
                    ]),
                );
            },
            &[expected],
        );
    }
    refused(
        "listed twice",
        |fixture| {
            let entry = ("personality_edge", "carrick-neutral", 1, REASON, 3734);
            add_edge(fixture);
            fixture.write(MOVES, &moves(&[entry, entry]));
        },
        &["listed twice"],
    );
    // A malformed entry is refused even when nothing grew and no base is
    // given: the file is checked on every run.
    let fixture = Fixture::new();
    fixture.write(
        MOVES,
        &moves(&[("personality_edge", "carrick-neutral", 1, "", 3734)]),
    );
    fixture.commit();
    let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .arg("--root")
        .arg(fixture.path())
        .arg("neutral-debt")
        .env_remove("CARRICK_AUTHORITY_BASE")
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
}

#[test]
fn an_admission_is_spent_once_it_is_in_the_base() {
    let fixture = Fixture::new();
    let entries = [
        ("personality_edge", "carrick-neutral", 2, REASON, 3734),
        ("personality_reach", "carrick-neutral", 1, REASON, 3734),
    ];
    add_edge(&fixture);
    fixture.write(MOVES, &moves(&entries));
    let (passed, output) = fixture.check();
    assert!(passed, "the admitted change lands: {output}");
    let landed = git(fixture.path(), &["rev-parse", "HEAD"]);

    // The next change inherits the entry. It is a no-op there: unchanged
    // code passes, and a further rise under the old ceiling is refused.
    fixture.append(NEUTRAL_SOURCE, "pub fn later() {}\n");
    fixture.commit();
    let (passed, output) = fixture.check_from(&landed);
    assert!(passed, "an inherited entry is not stale: {output}");
    fixture.append(
        NEUTRAL_MANIFEST,
        &format!("[dev-dependencies]\ncarrick-personality-linux = {LINUX}\n"),
    );
    fixture.commit();
    let (passed, output) = fixture.check_from(&landed);
    assert!(!passed, "a spent admission admits nothing: {output}");
    assert!(
        output.contains("personality_edge for carrick-neutral: 1 -> 2"),
        "{output}"
    );
}

#[test]
fn an_admission_that_admits_nothing_is_stale() {
    refused(
        "no growth",
        |fixture| {
            fixture.write(
                MOVES,
                &moves(&[("personality_edge", "carrick-neutral", 1, REASON, 3734)]),
            );
        },
        &["stale neutral debt admission", "0 -> 0"],
    );
}

#[test]
fn a_corrupt_policy_or_an_empty_tree_fails_closed() {
    refused(
        "no crates",
        |fixture| {
            std::fs::remove_dir_all(fixture.file("crates")).unwrap();
            std::fs::create_dir(fixture.file("crates")).unwrap();
        },
        &["the census is vacuous"],
    );
    refused(
        "a workspace member outside crates/",
        |fixture| {
            let workspace = std::fs::read_to_string(fixture.file("Cargo.toml")).unwrap();
            fixture.write(
                "Cargo.toml",
                &workspace.replace("[\"crates/*\"]", "[\"crates/*\", \"kernel/*\"]"),
            );
            fixture.write(
                "kernel/carrick-hidden/Cargo.toml",
                &manifest(
                    "carrick-hidden",
                    &format!("[dependencies]\ncarrick-personality-linux = {LINUX}\n"),
                ),
            );
            fixture.write(
                "kernel/carrick-hidden/src/lib.rs",
                "pub use carrick_personality_linux::A;\n",
            );
        },
        &["workspace members must be exactly"],
    );
    refused(
        "corrupt policy",
        |fixture| fixture.write("scripts/migrate/neutral-debt-policy.json", "{"),
        &["neutral-debt-policy.json"],
    );
    refused(
        "unknown field",
        |fixture| {
            let mut policy: serde_json::Value = serde_json::from_str(POLICY).unwrap();
            policy["ignore"] = serde_json::json!(["carrick-neutral"]);
            fixture.write(
                "scripts/migrate/neutral-debt-policy.json",
                &policy.to_string(),
            );
        },
        &["unknown field"],
    );
    refused(
        "unlexable source",
        |fixture| fixture.append(NEUTRAL_SOURCE, "pub fn broken() { \"\n"),
        &["carrick-neutral/src/lib.rs"],
    );
}

/// The hosted gate runs the ratchet: `lint-source` reports it red on an
/// injected edge and green without it. The fixture has none of the other
/// ratchets' inputs, so only this check's verdict line is read.
#[test]
fn lint_source_runs_the_ratchet() {
    let fixture = Fixture::new();
    let lint = |expected: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .arg("--root")
            .arg(fixture.path())
            .arg("lint-source")
            .env("CARRICK_AUTHORITY_BASE", &fixture.base)
            .env_remove("CARRICK_PROBE_COVERAGE_BASE")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            stdout.contains(&format!("lint-source: neutral-debt: {expected}")),
            "{stdout}"
        );
        stdout
    };
    fixture.append(NEUTRAL_SOURCE, "pub fn later() {}\n");
    fixture.commit();
    lint("ok");
    add_edge(&fixture);
    fixture.commit();
    let stdout = lint("FAIL");
    assert!(
        stdout.contains("personality_edge for carrick-neutral: 0 -> 1"),
        "{stdout}"
    );
}

/// The real tree, as the gate sees it: one personality edge injected into a
/// crate that has none is refused, and the same tree without it passes.
#[test]
fn an_injected_edge_on_the_real_tree_is_refused() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fixture = tempfile::tempdir().unwrap();
    let files = git(
        &root,
        &["ls-files", "--", "Cargo.toml", "crates", "scripts/migrate"],
    );
    for relative in files.lines() {
        let source = root.join(relative);
        let target = fixture.path().join(relative);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        if source.symlink_metadata().unwrap().file_type().is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(source).unwrap(), target).unwrap();
        } else {
            std::fs::copy(source, target).unwrap();
        }
    }
    git(fixture.path(), &["init", "-q"]);
    git(fixture.path(), &["add", "."]);
    git(fixture.path(), &["commit", "-q", "-m", "base"]);
    let base = git(fixture.path(), &["rev-parse", "HEAD"]);
    let check = || {
        let output = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .arg("--root")
            .arg(fixture.path())
            .args(["neutral-debt", "--base", &base])
            .env_remove("CARRICK_AUTHORITY_BASE")
            .output()
            .unwrap();
        (
            output.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
        )
    };

    // Each personality-side crate of the director's ruling on #3736: the
    // Linux personality itself and the two Linux-specific kernel crates.
    let manifest = fixture.path().join("crates/carrick-sched-core/Cargo.toml");
    let clean = std::fs::read_to_string(&manifest).unwrap();
    for personality in [
        "carrick-personality-linux",
        "carrick-el1-linux",
        "carrick-signal-linux",
    ] {
        std::fs::write(
            &manifest,
            format!(
                "{clean}\n[target.'cfg(any())'.dev-dependencies]\n{personality} = {{ path = \"../{personality}\" }}\n"
            ),
        )
        .unwrap();
        git(fixture.path(), &["commit", "-q", "-am", "inject"]);
        let (passed, output) = check();
        assert!(!passed, "{personality}: {output}");
        assert!(
            output.contains("personality_edge for carrick-sched-core: 0 -> 1"),
            "{personality}: {output}"
        );
        // The same head without the edge is green, so the edge is the cause.
        std::fs::write(&manifest, &clean).unwrap();
        git(fixture.path(), &["commit", "-q", "-am", "retract"]);
        let (passed, output) = check();
        assert!(passed, "{personality}: {output}");
    }
}

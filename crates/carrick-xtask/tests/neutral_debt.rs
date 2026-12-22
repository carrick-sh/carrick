//! `carrick-xtask neutral-debt` driven as the gate runs it: the real binary,
//! a real git base, and a head that injects one new piece of debt (#3734).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

const POLICY: &str = r#"{
  "schema": 3,
  "personality_crates": ["carrick-personality-linux"],
  "personality_binders": ["carrick-binder"],
  "backend_crates": ["carrick-vmm-x"],
  "neutral_crates": ["carrick-debtor", "carrick-devonly", "carrick-neutral"],
  "external_loads": [],
  "gate_host_unbuilt": [],
  "gate_host_features": []
}"#;

const POLICY_FILE: &str = "scripts/migrate/neutral-debt-policy.json";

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
        fixture.write(POLICY_FILE, POLICY);
        for (name, tables, source) in [
            (
                "carrick-personality-linux",
                "",
                "pub struct A; pub struct B;\npub type Result<T> = core::result::Result<T, ()>;\n",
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

    /// A new workspace crate, listed as neutral: a new crate joins
    /// `neutral_crates` without an admission.
    fn add_crate(&self, name: &str, tables: &str, source: &str) {
        self.write(
            &format!("crates/{name}/Cargo.toml"),
            &manifest(name, tables),
        );
        self.write(&format!("crates/{name}/src/lib.rs"), source);
        self.edit_policy(|policy| {
            policy["neutral_crates"]
                .as_array_mut()
                .unwrap()
                .push(name.into());
        });
    }

    fn edit_policy(&self, edit: impl FnOnce(&mut serde_json::Value)) {
        let mut policy: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(self.file(POLICY_FILE)).unwrap())
                .unwrap();
        edit(&mut policy);
        self.write(POLICY_FILE, &serde_json::to_string_pretty(&policy).unwrap());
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
        self.check_with(base, Command::new(env!("CARGO_BIN_EXE_carrick-xtask")))
    }

    fn check_with(&self, base: &str, mut command: Command) -> (bool, String) {
        let output = command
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

/// Keep a local package out of the fixture workspace.
fn exclude(fixture: &Fixture, directory: &str) {
    let workspace = std::fs::read_to_string(fixture.file("Cargo.toml")).unwrap();
    fixture.write(
        "Cargo.toml",
        &workspace.replacen(
            "members = [\"crates/*\"]",
            &format!("members = [\"crates/*\"]\nexclude = [\"{directory}\"]"),
            1,
        ),
    );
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
            "optional",
            "[dependencies]\ncarrick-personality-linux = { path = \"../carrick-personality-linux\", optional = true }\n"
                .to_owned(),
        ),
        (
            "out of tree",
            "[dependencies]\nacme-personality-plan9 = { path = \"../../elsewhere\" }\n".to_owned(),
        ),
    ] {
        refused(
            case,
            |fixture| {
                // An out-of-tree personality, used only by its own case.
                exclude(fixture, "elsewhere");
                fixture.write("elsewhere/Cargo.toml", &manifest("acme-personality-plan9", ""));
                fixture.write("elsewhere/src/lib.rs", "pub struct Plan9;\n");
                fixture.append(NEUTRAL_MANIFEST, &tables);
            },
            &edge,
        );
    }
    // The neutral API crate is named like a personality and is not one.
    admitted("neutral api", |fixture| {
        fixture.add_crate("carrick-personality-api", "", "pub struct Api;\n");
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
        // A binder sits above the kernel: an edge onto one is an edge onto
        // the personality. Any other crate is reached, not depended on.
        assert_eq!(
            output.contains("personality_edge for carrick-neutral: 0 -> 1"),
            through == "carrick-binder",
            "{through}: {output}"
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
            "#[cfg(target_arch = \"aarch64\")]\nfn arm() {}\nfn main() {}\n",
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

/// Moving a crate onto any side, between sides, or off one is a recorded
/// admission (layer 1): each side's list is read from the policy file.
#[test]
fn reclassifying_a_crate_out_of_the_census_is_refused() {
    for (list, family) in [
        ("personality_binders", "binder_side"),
        ("personality_crates", "personality_side"),
        ("backend_crates", "backend_side"),
    ] {
        refused(
            list,
            |fixture| {
                fixture.edit_policy(|policy| {
                    policy["neutral_crates"]
                        .as_array_mut()
                        .unwrap()
                        .retain(|name| name != "carrick-debtor");
                    policy[list]
                        .as_array_mut()
                        .unwrap()
                        .push("carrick-debtor".into());
                });
            },
            &[
                "neutral debt membership changed",
                &format!("carrick-debtor: neutral_side -> {family}"),
            ],
        );
    }
    // A new crate joins `neutral_crates` freely, but nowhere else.
    admitted("a new neutral crate", |fixture| {
        fixture.add_crate("carrick-fresh", "", "pub fn fresh() {}\n");
    });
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
            fixture.edit_policy(|policy| {
                policy["personality_crates"]
                    .as_array_mut()
                    .unwrap()
                    .push("carrick-personality-glue".into());
            });
        },
        &["carrick-personality-glue: unlisted -> personality_side"],
    );
    // Named like a personality, it cannot be listed as anything else.
    refused(
        "a personality listed as neutral",
        |fixture| {
            fixture.add_crate("carrick-Personality-plan9", "", "pub struct A;\n");
        },
        &["carrick-Personality-plan9 is named like a personality"],
    );
    // A member on no list, and a listed crate that is not a member.
    refused(
        "unlisted member",
        |fixture| {
            fixture.write(
                "crates/carrick-stray/Cargo.toml",
                &manifest("carrick-stray", ""),
            );
            fixture.write("crates/carrick-stray/src/lib.rs", "pub fn stray() {}\n");
        },
        &["carrick-stray is on no list"],
    );
    refused(
        "stale list entry",
        |fixture| {
            fixture.edit_policy(|policy| {
                policy["personality_binders"]
                    .as_array_mut()
                    .unwrap()
                    .push("carrick-future".into());
            });
        },
        &["carrick-future is listed but is not a workspace member"],
    );
    // The admitted move passes, and the admission must match a move.
    admitted("admitted move", |fixture| {
        fixture.edit_policy(|policy| {
            policy["neutral_crates"]
                .as_array_mut()
                .unwrap()
                .retain(|name| name != "carrick-debtor");
            policy["personality_binders"]
                .as_array_mut()
                .unwrap()
                .push("carrick-debtor".into());
        });
        fixture.write(
            MOVES,
            &moves(&[("binder_side", "carrick-debtor", 1, REASON, 3734)]),
        );
    });
    refused(
        "admission without a move",
        |fixture| {
            fixture.write(
                MOVES,
                &moves(&[("binder_side", "carrick-debtor", 1, REASON, 3734)]),
            );
        },
        &["stale neutral debt admission: binder_side for carrick-debtor"],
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

/// A `gate_host_unbuilt` entry: itself an admission, with a reason and a
/// retiring issue.
fn unbuilt(name: &str) -> serde_json::Value {
    serde_json::json!({"crate_name": name, "reason": REASON, "issue": 3734})
}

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
        &["cargo metadata failed"],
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
                    "[dependencies]\ncarrick-personality-linux = { path = \"../../crates/carrick-personality-linux\" }\n",
                ),
            );
            fixture.write(
                "kernel/carrick-hidden/src/lib.rs",
                "pub use carrick_personality_linux::A;\n",
            );
        },
        &["workspace members outside crates/", "carrick-hidden"],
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
            // Both bases set: the fixture has no origin/main to derive from.
            .env("CARRICK_PROBE_COVERAGE_BASE", &fixture.base)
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
        &[
            "ls-files",
            "--",
            "Cargo.toml",
            "Cargo.lock",
            ".cargo",
            "crates",
            "experiments",
            "scripts/migrate",
        ],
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
            // The counters only: the loads compile the whole tree, which
            // the hosted gate does on the real checkout.
            .env("CARRICK_NEUTRAL_DEBT_LOADS", "0")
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

// Review round 1 on #3736: seven ways around the census, each refused.

/// P0-1: a `cfg_attr`'s applied `cfg`, and a raw string feature, select a
/// backend as surely as a plain `cfg` does.
#[test]
fn a_backend_arm_inside_cfg_attr_or_a_raw_string_is_refused() {
    for (case, text) in [
        (
            "applied cfg",
            "#[cfg_attr(all(), cfg(target_arch = \"x86_64\"))]\npub fn handler_a() {}\n",
        ),
        (
            "applied feature",
            "#[cfg_attr(not(test), cfg(feature = \"soft-a64\"))]\npub fn handler_b() {}\n",
        ),
        (
            "raw feature",
            "#[cfg(feature = r\"hvf\")]\npub fn handler_c() {}\n",
        ),
        (
            "raw hashed feature",
            "#[cfg(feature = r#\"soft\"#)]\npub fn handler_d() {}\n",
        ),
        (
            "backend-named custom cfg",
            "#[cfg(carrick_kvm)]\npub fn handler_e() {}\n",
        ),
    ] {
        refused(
            case,
            |fixture| fixture.append(NEUTRAL_SOURCE, text),
            &["backend_cfg for carrick-neutral: 0 -> 1"],
        );
    }
    admitted("cfg_attr on a neutral condition", |fixture| {
        fixture.append(
            NEUTRAL_SOURCE,
            "#[cfg_attr(all(), cfg(feature = \"std\"))]\npub fn handler() {}\n",
        );
    });
}

/// P0-2: a selector passed to a macro that applies it with `#[cfg($p)]`.
#[test]
fn a_macro_generated_backend_arm_is_refused() {
    refused(
        "selector as a macro argument",
        |fixture| {
            fixture.append(
                NEUTRAL_SOURCE,
                "macro_rules! arch_gate { ($p:meta, $i:item) => { #[cfg($p)] $i }; }\n",
            );
            // The definition alone is a predicate the scanner cannot see.
            fixture.commit();
            fixture.append(
                NEUTRAL_SOURCE,
                "arch_gate!(target_arch = \"x86_64\", pub fn handler() {});\n",
            );
        },
        &["backend_cfg for carrick-neutral: 0 -> 2"],
    );
    refused(
        "feature as a macro argument",
        |fixture| {
            fixture.append(
                NEUTRAL_SOURCE,
                "gate!(feature = \"hvf\", pub fn handler() {});\n",
            );
        },
        &["backend_cfg for carrick-neutral: 0 -> 1"],
    );
}

const X86_ARM: &str = "#[cfg(target_arch = \"x86_64\")]\npub fn x86_copy() {}\n";

/// P0-3: no file name, directory name, `#[path]`, nested manifest or
/// symlink takes compiled code out of the census.
#[test]
fn code_loaded_from_anywhere_is_counted() {
    let cfg = "backend_cfg for carrick-neutral: 0 -> 1";
    for (case, declaration, file) in [
        (
            "path into a tests directory",
            "#[path = \"tests/prod.rs\"] pub mod prod1;\n",
            "crates/carrick-neutral/src/tests/prod.rs",
        ),
        (
            "path to a *_tests.rs file",
            "#[path = \"prod_tests.rs\"] pub mod prod2;\n",
            "crates/carrick-neutral/src/prod_tests.rs",
        ),
        (
            "plain module named tests",
            "pub mod tests;\n",
            "crates/carrick-neutral/src/tests.rs",
        ),
        (
            "module named target",
            "pub mod target;\n",
            "crates/carrick-neutral/src/target/mod.rs",
        ),
        (
            "path into the crate's test target",
            "#[path = \"../tests/prod.rs\"] pub mod prod3;\n",
            "crates/carrick-neutral/tests/prod.rs",
        ),
    ] {
        refused(
            case,
            |fixture| {
                fixture.append(NEUTRAL_SOURCE, declaration);
                fixture.write(file, X86_ARM);
            },
            &[cfg],
        );
    }
    refused(
        "module beside a dummy manifest",
        |fixture| {
            fixture.append(NEUTRAL_SOURCE, "pub mod hidden;\n");
            fixture.write("crates/carrick-neutral/src/hidden/Cargo.toml", "");
            fixture.write("crates/carrick-neutral/src/hidden/mod.rs", X86_ARM);
        },
        &[cfg],
    );
    // A file of another crate is counted for the crate that loads it.
    refused(
        "path into a binder's sources",
        |fixture| {
            fixture.append(
                "crates/carrick-debtor/src/lib.rs",
                "#[path = \"../../carrick-binder/src/sneaky_ref.rs\"] pub mod sneaky_ref;\n",
            );
            fixture.write(
                "crates/carrick-binder/src/sneaky_ref.rs",
                "pub type T = (carrick_personality_linux::A, carrick_personality_linux::B);\n",
            );
        },
        &["personality_ref for carrick-debtor: 2 -> 4"],
    );
    let external = "external_path for carrick-neutral: 0 -> 1";
    for (case, declaration) in [
        (
            "path outside crates/",
            "#[path = \"../../../extra/sneaky.rs\"] pub mod sneaky;\n",
        ),
        (
            "cfg_attr path outside crates/",
            "#[cfg_attr(all(), path = \"../../../extra/sneaky.rs\")] pub mod sneaky;\n",
        ),
        (
            "include outside crates/",
            "include!(\"../../../extra/sneaky.rs\");\n",
        ),
        (
            "include of a computed path",
            "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n",
        ),
    ] {
        refused(
            case,
            |fixture| {
                fixture.append(NEUTRAL_SOURCE, declaration);
                fixture.write("extra/sneaky.rs", X86_ARM);
            },
            &[external],
        );
    }
    refused(
        "module through a symlink",
        |fixture| {
            fixture.write("extra/linked.rs", X86_ARM);
            std::os::unix::fs::symlink(
                "../../../extra/linked.rs",
                fixture.file("crates/carrick-neutral/src/linked.rs"),
            )
            .unwrap();
            fixture.append(NEUTRAL_SOURCE, "pub mod linked;\n");
        },
        &[external],
    );
    refused(
        "module in a symlinked directory",
        |fixture| {
            fixture.write("extra/dir/mod.rs", X86_ARM);
            std::os::unix::fs::symlink(
                "../../../extra/dir",
                fixture.file("crates/carrick-neutral/src/linkdir"),
            )
            .unwrap();
            fixture.append(NEUTRAL_SOURCE, "pub mod linkdir;\n");
        },
        &[external],
    );
    refused(
        "a library target outside crates/",
        |fixture| {
            fixture.append(NEUTRAL_MANIFEST, "[lib]\npath = \"../../extra/lib.rs\"\n");
            fixture.write("extra/lib.rs", X86_ARM);
        },
        &["outside crates/"],
    );
    // A `#[cfg(test)]` module is still test-only, whatever its file is called.
    admitted("test-only module", |fixture| {
        fixture.append(NEUTRAL_SOURCE, "#[cfg(test)]\nmod checks;\n");
        fixture.write("crates/carrick-neutral/src/checks.rs", X86_ARM);
    });
}

/// P0-4: every way Rust binds a personality name counts its uses.
#[test]
fn every_binding_of_a_personality_name_counts() {
    let debtor = "crates/carrick-debtor/src/lib.rs";
    let four = "pub type T = (p::mm::A, p::mm::B, p::mm::C, p::mm::D);\n";
    for (case, files) in [
        (
            "braced self alias",
            vec![(debtor, format!("use carrick_personality_linux::{{self as p}};\n{four}"))],
        ),
        (
            "braced module alias",
            vec![(
                debtor,
                "use carrick_personality_linux::{mm as m};\npub type T = (m::A, m::B, m::C, m::D);\n"
                    .to_owned(),
            )],
        ),
        (
            "alias declared below its uses",
            vec![(debtor, format!("{four}use carrick_personality_linux as p;\n"))],
        ),
        (
            "module import without an alias",
            vec![(
                debtor,
                "use carrick_personality_linux::mm;\npub type T = (mm::A, mm::B, mm::C, mm::D);\n"
                    .to_owned(),
            )],
        ),
        (
            "alias in another file",
            vec![
                (
                    debtor,
                    "pub(crate) use carrick_personality_linux as p;\npub mod sub;\n".to_owned(),
                ),
                (
                    "crates/carrick-debtor/src/sub.rs",
                    "pub type T = (crate::p::mm::A, crate::p::mm::B, crate::p::mm::C, crate::p::mm::D);\n"
                        .to_owned(),
                ),
            ],
        ),
        (
            "extern crate alias in another file",
            vec![
                (
                    debtor,
                    "extern crate carrick_personality_linux as p;\npub mod sub;\n".to_owned(),
                ),
                (
                    "crates/carrick-debtor/src/sub.rs",
                    format!("use super::*;\n{four}"),
                ),
            ],
        ),
        (
            "raw identifier",
            vec![(
                debtor,
                "use r#carrick_personality_linux::mm::{A, B, C, D};\n".to_owned(),
            )],
        ),
    ] {
        refused(
            case,
            |fixture| {
                for (file, text) in &files {
                    fixture.write(file, text);
                }
            },
            &["personality_ref for carrick-debtor: 2 -> "],
        );
    }
    refused(
        "raw backend item names",
        |fixture| {
            fixture.append(
                NEUTRAL_SOURCE,
                "pub fn r#x86_setup() {}\npub struct r#KvmSlot;\n",
            )
        },
        &["backend_item for carrick-neutral: 0 -> 2"],
    );
    // A name bound from the personality in one file is not the personality
    // where a foreign path reaches the same name.
    let fixture = Fixture::new();
    fixture.append(
        debtor,
        "use carrick_personality_linux::Result;\npub mod other;\n",
    );
    fixture.write("crates/carrick-debtor/src/other.rs", "pub fn quiet() {}\n");
    let base = fixture.commit();
    fixture.write(
        "crates/carrick-debtor/src/other.rs",
        "use std::io::Result;\npub fn f() -> std::io::Result<()> { let _: core::result::Result<(), ()> = Ok(()); Ok(()) }\n",
    );
    fixture.commit();
    let (passed, output) = fixture.check_from(&base);
    assert!(passed, "same name through a foreign path: {output}");
    // A local name that is not a personality binding stays out.
    admitted("an unrelated local of the same name", |fixture| {
        fixture.append(
            "crates/carrick-neutral/src/lib.rs",
            "pub fn f() { let p = 1; let _ = p; }\n",
        );
    });
}

/// P0-5: code a path dependency compiles from outside the census, and the
/// underscore spellings of the dev and build tables.
#[test]
fn a_path_dependency_outside_the_census_is_refused() {
    let shim = |fixture: &Fixture| {
        // Outside the workspace (Cargo makes a path dependency under the
        // root a member unless it is excluded).
        exclude(fixture, "tools/shim");
        fixture.write(
            "tools/shim/Cargo.toml",
            &manifest(
                "helper-shim",
                "[dependencies]\ncarrick-personality-linux = { path = \"../../crates/carrick-personality-linux\" }\n",
            ),
        );
        fixture.write("tools/shim/src/lib.rs", X86_ARM);
    };
    let external = "external_crate for carrick-neutral: 0 -> 1";
    for table in ["dependencies", "build-dependencies", "dev-dependencies"] {
        refused(
            table,
            |fixture| {
                shim(fixture);
                fixture.append(
                    NEUTRAL_MANIFEST,
                    &format!("[{table}]\nhelper-shim = {{ path = \"../../tools/shim\" }}\n"),
                );
            },
            &[external],
        );
    }
    refused(
        "nested package",
        |fixture| {
            fixture.write(
                "crates/carrick-neutral/subcrate/Cargo.toml",
                &manifest(
                    "nested-sub",
                    "[dependencies]\ncarrick-personality-linux = { path = \"../../carrick-personality-linux\" }\n",
                ),
            );
            fixture.write("crates/carrick-neutral/subcrate/src/lib.rs", X86_ARM);
            fixture.append(
                NEUTRAL_MANIFEST,
                "[dependencies]\nnested-sub = { path = \"subcrate\" }\n",
            );
        },
        // Cargo makes it a member, which the source census would not read.
        &["workspace members outside crates/", "nested-sub"],
    );
    // A workspace-inherited entry is resolved like any other. (An unused
    // `[workspace.dependencies]` or `[patch]` entry compiles nothing, so it
    // is no debt; a used one is an edge in the resolved graph.)
    refused(
        "workspace dependency",
        |fixture| {
            shim(fixture);
            fixture.append("Cargo.toml", "helper-shim = { path = \"tools/shim\" }\n");
            fixture.append(
                NEUTRAL_MANIFEST,
                "[dependencies]\nhelper-shim = { workspace = true }\n",
            );
        },
        &[external, "personality_reach for carrick-neutral: 0 -> 1"],
    );
    for table in ["build_dependencies", "dev_dependencies"] {
        refused(
            table,
            |fixture| {
                // Edition 2024 refuses the underscore spellings; 2021 takes them.
                let text = std::fs::read_to_string(fixture.file(NEUTRAL_MANIFEST)).unwrap();
                fixture.write(
                    NEUTRAL_MANIFEST,
                    &text.replace("edition = \"2024\"", "edition = \"2021\""),
                );
                fixture.append(
                    NEUTRAL_MANIFEST,
                    &format!("[{table}]\ncarrick-personality-linux = {LINUX}\n"),
                );
            },
            &["personality_edge for carrick-neutral: 0 -> 1"],
        );
    }
}

/// P0-6: a binder, or any crate that re-exports the personality, is the
/// personality to the crate that uses it.
#[test]
fn reaching_the_personality_through_a_reexport_is_refused() {
    refused(
        "binder edge and references",
        |fixture| {
            fixture.append(
                NEUTRAL_MANIFEST,
                "[dependencies]\ncarrick-binder = { path = \"../carrick-binder\" }\n",
            );
            fixture.append(
                NEUTRAL_SOURCE,
                "pub type Leaked = (carrick_binder::mm::A, carrick_binder::mm::C);\n",
            );
        },
        &[
            "personality_edge for carrick-neutral: 0 -> 1",
            "personality_reach for carrick-neutral: 0 -> 1",
            "personality_ref for carrick-neutral: 0 -> 2",
        ],
    );
    // A crate that already reaches the personality through a re-exporting
    // dependency: more use of the re-export is more debt.
    let fixture = Fixture::new();
    fixture.append(
        "crates/carrick-debtor/src/lib.rs",
        "pub use carrick_personality_linux as plx;\n",
    );
    fixture.add_crate(
        "carrick-user",
        "[dependencies]\ncarrick-debtor = { path = \"../carrick-debtor\" }\n",
        "pub fn quiet() {}\n",
    );
    let base = fixture.commit();
    fixture.append(
        "crates/carrick-user/src/lib.rs",
        "pub type Leaked = (carrick_debtor::plx::A, carrick_debtor::plx::B);\n",
    );
    fixture.commit();
    let (passed, output) = fixture.check_from(&base);
    assert!(!passed, "{output}");
    assert!(
        output.contains("personality_ref for carrick-user: 0 -> 2"),
        "{output}"
    );
    // A second reaching edge is a second count.
    refused(
        "second reaching edge",
        |fixture| {
            fixture.append(
                "crates/carrick-devonly/Cargo.toml",
                "[dependencies]\ncarrick-debtor = { path = \"../carrick-debtor\" }\n",
            );
        },
        &["personality_reach for carrick-devonly: 1 -> 2"],
    );
}

/// P0-7: dropping a personality from the policy does not drop its debt.
#[test]
fn delisting_a_personality_keeps_its_edges_counted() {
    let fixture = Fixture::new();
    fixture.write(
        "crates/carrick-el1-linux/Cargo.toml",
        &manifest("carrick-el1-linux", ""),
    );
    fixture.write("crates/carrick-el1-linux/src/lib.rs", "pub struct A;\n");
    fixture.edit_policy(|policy| {
        policy["personality_crates"]
            .as_array_mut()
            .unwrap()
            .push("carrick-el1-linux".into());
    });
    let base = fixture.commit();
    // Round 1, P0-7: delisting and the edge in one change.
    let delist = |fixture: &Fixture| {
        fixture.edit_policy(|policy| {
            policy["personality_crates"]
                .as_array_mut()
                .unwrap()
                .retain(|name| name != "carrick-el1-linux");
            policy["neutral_crates"]
                .as_array_mut()
                .unwrap()
                .push("carrick-el1-linux".into());
        });
    };
    delist(&fixture);
    fixture.append(
        NEUTRAL_MANIFEST,
        "[dependencies]\ncarrick-el1-linux = { path = \"../carrick-el1-linux\" }\n",
    );
    fixture.append(NEUTRAL_SOURCE, "pub type X = carrick_el1_linux::A;\n");
    fixture.commit();
    let (passed, output) = fixture.check_from(&base);
    assert!(!passed, "{output}");
    assert!(
        output.contains("carrick-el1-linux: personality_side -> neutral_side"),
        "{output}"
    );
    // Round 2, P0-1: the first step of a two-step delisting (the policy
    // edit alone) is refused, so the second step never has a base to use.
    git(fixture.path(), &["reset", "-q", "--hard", &base]);
    delist(&fixture);
    fixture.commit();
    let (passed, output) = fixture.check_from(&base);
    assert!(!passed, "policy-only delisting: {output}");
    assert!(
        output.contains("carrick-el1-linux: personality_side -> neutral_side"),
        "{output}"
    );
    // Dropping it from every list is refused too.
    git(fixture.path(), &["reset", "-q", "--hard", &base]);
    fixture.edit_policy(|policy| {
        policy["personality_crates"]
            .as_array_mut()
            .unwrap()
            .retain(|name| name != "carrick-el1-linux");
    });
    fixture.commit();
    let (passed, output) = fixture.check_from(&base);
    assert!(!passed, "{output}");
    assert!(
        output.contains("carrick-el1-linux is on no list"),
        "{output}"
    );
}

// Layer 1 (director ruling after round 2 on #3736): the compiler's own
// dep-info and Cargo's resolved graph are the hard boundary.

/// A sneaky file outside every crate, which compiles on its own.
const SNEAKY: &str = "pub fn sneaky() {}\n";

/// Each way the reviewers made rustc read a file from outside the crate is
/// refused by the compiler's own record of what it read, whatever the
/// syntax, and whether or not the source census sees it.
#[test]
fn the_compiler_reads_every_load_from_outside_the_crate() {
    let sneaky = "carrick-neutral reads extra/sneaky.rs";
    for (case, source, expected) in [
        // Round 2, P0-2: `#[path]` on an inline module.
        (
            "path on an inline module",
            "#[path = \"../../../extra\"]\npub mod a { pub mod sneaky; }\n",
            sneaky,
        ),
        (
            "cfg_attr path on an inline module",
            "#[cfg_attr(all(), path = \"../../../extra\")]\npub mod a { pub mod sneaky; }\n",
            sneaky,
        ),
        // Round 2, P0-4: `include!` under another name.
        (
            "aliased include",
            "use core::include as inc;\ninc!(\"../../../extra/sneaky.rs\");\n",
            sneaky,
        ),
        // Round 1, P0-3: a computed path, a plain escape, another crate.
        (
            "computed include",
            "include!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../extra/sneaky.rs\"));\n",
            sneaky,
        ),
        (
            "path outside crates/",
            "#[path = \"../../../extra/sneaky.rs\"]\npub mod sneaky;\n",
            sneaky,
        ),
        (
            "another crate's file",
            "#[path = \"../../carrick-vmm-x/src/lib.rs\"]\npub mod stolen;\n",
            "carrick-neutral reads crates/carrick-vmm-x/src/lib.rs",
        ),
    ] {
        refused(
            case,
            |fixture| {
                fixture.write("extra/sneaky.rs", SNEAKY);
                fixture.append(NEUTRAL_SOURCE, source);
            },
            &["the compiler read code the policy does not list", expected],
        );
    }
    // Round 1, P0-3: a symlink resolves to where the file really is.
    refused(
        "module through a symlink",
        |fixture| {
            fixture.write("extra/sneaky.rs", SNEAKY);
            std::os::unix::fs::symlink(
                "../../../extra/sneaky.rs",
                fixture.file("crates/carrick-neutral/src/linked.rs"),
            )
            .unwrap();
            fixture.append(NEUTRAL_SOURCE, "pub mod linked;\n");
        },
        &[sneaky],
    );
    // The source census refuses a target root outside `crates/`; the
    // compiler's verdict on the load is still reported beside it.
    refused(
        "library root outside crates/",
        |fixture| {
            fixture.write("extra/lib.rs", SNEAKY);
            fixture.append(NEUTRAL_MANIFEST, "[lib]\npath = \"../../extra/lib.rs\"\n");
        },
        &["outside crates/", "carrick-neutral reads extra/lib.rs"],
    );
    // Every target is compiled: a test target's load is read too.
    refused(
        "integration test",
        |fixture| {
            fixture.write("extra/sneaky.rs", SNEAKY);
            fixture.write(
                "crates/carrick-neutral/tests/escape.rs",
                "#[path = \"../../../extra/sneaky.rs\"]\nmod sneaky;\n#[test]\nfn t() { sneaky::sneaky(); }\n",
            );
        },
        &[sneaky],
    );
    // A build script's output is outside the crate too.
    refused(
        "build script output",
        |fixture| {
            fixture.write("extra/sneaky.rs", SNEAKY);
            fixture.write(
                "crates/carrick-neutral/build.rs",
                "fn main() {\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    \
                 std::fs::copy(\"../../extra/sneaky.rs\", format!(\"{out}/generated.rs\")).unwrap();\n}\n",
            );
            fixture.append(
                NEUTRAL_SOURCE,
                "include!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\"));\n",
            );
        },
        &["carrick-neutral reads $OUT_DIR/generated.rs"],
    );
    // Listing the load is a rise of `external_load`: it needs an admission,
    // and with one the same load passes.
    let list = |fixture: &Fixture| {
        fixture.write("extra/sneaky.rs", SNEAKY);
        fixture.append(
            NEUTRAL_SOURCE,
            "#[path = \"../../../extra\"]\npub mod a { pub mod sneaky; }\n",
        );
        fixture.edit_policy(|policy| {
            policy["external_loads"].as_array_mut().unwrap().push(
                serde_json::json!({"crate_name": "carrick-neutral", "file": "extra/sneaky.rs"}),
            );
        });
    };
    refused(
        "listed without an admission",
        list,
        &["external_load for carrick-neutral: 0 -> 1"],
    );
    admitted("listed with an admission", |fixture| {
        list(fixture);
        fixture.write(
            MOVES,
            &moves(&[("external_load", "carrick-neutral", 1, REASON, 3734)]),
        );
    });
}

/// A crate the gate host cannot compile has unread loads, so it must be
/// listed; listing it is a rise like any other.
#[test]
fn a_crate_the_gate_host_cannot_build_is_refused() {
    let broken = |fixture: &Fixture| {
        fixture.append(NEUTRAL_SOURCE, "pub fn broken() -> u32 { \"no\" }\n");
    };
    refused(
        "unbuilt",
        broken,
        &["carrick-neutral did not build on the gate host"],
    );
    refused(
        "listed without an admission",
        |fixture| {
            broken(fixture);
            fixture.edit_policy(|policy| {
                policy["gate_host_unbuilt"]
                    .as_array_mut()
                    .unwrap()
                    .push(unbuilt("carrick-neutral"));
            });
        },
        &["gate_host_unbuilt for carrick-neutral: 0 -> 1"],
    );
}

/// Round 2, P0-7: a workspace proc-macro can emit anything from a string,
/// so an edge onto a local one is counted from the resolved graph.
#[test]
fn an_edge_onto_a_local_proc_macro_is_refused() {
    refused(
        "proc-macro",
        |fixture| {
            fixture.add_crate(
                "carrick-gen",
                "[lib]\nproc-macro = true\n",
                "extern crate proc_macro;\n#[proc_macro]\npub fn emit(_: proc_macro::TokenStream) -> proc_macro::TokenStream {\n    \"pub fn x86_copy() {}\".parse().unwrap()\n}\n",
            );
            fixture.append(
                NEUTRAL_MANIFEST,
                "[dependencies]\ncarrick-gen = { path = \"../carrick-gen\" }\n",
            );
            fixture.append(NEUTRAL_SOURCE, "carrick_gen::emit!();\n");
        },
        &["codegen_edge for carrick-neutral: 0 -> 1"],
    );
}

/// Round 2, P0-6: a crate's dev-dependency on itself (for its own test
/// features) adds no edge and no reach.
#[test]
fn a_self_dev_dependency_adds_no_reach() {
    admitted("self dev-dependency", |fixture| {
        fixture.append(
            "crates/carrick-debtor/Cargo.toml",
            "[features]\ntest-support = []\n[dev-dependencies]\ncarrick-debtor = { path = \".\", features = [\"test-support\"] }\n",
        );
    });
}

/// A crate whose default features do not build on the gate host is read in
/// a second pass with the policy's `gate_host_features`, so its loads are
/// still the compiler's to report.
#[test]
fn a_crate_built_with_the_gate_host_features_is_read() {
    let platform = |fixture: &Fixture| {
        fixture.write("extra/sneaky.rs", SNEAKY);
        fixture.append(
            NEUTRAL_MANIFEST,
            "[features]\ndefault = [\"other-host\"]\nother-host = []\nthis-host = []\n",
        );
        fixture.append(
            NEUTRAL_SOURCE,
            "#[cfg(feature = \"other-host\")]\ncompile_error!(\"not on this host\");\n\
             #[path = \"../../../extra\"]\npub mod a { pub mod sneaky; }\n",
        );
    };
    refused(
        "without gate host features",
        platform,
        &["carrick-neutral did not build on the gate host"],
    );
    refused(
        "with gate host features",
        |fixture| {
            platform(fixture);
            fixture.edit_policy(|policy| {
                policy["gate_host_features"] = serde_json::json!(["this-host"]);
            });
        },
        &["carrick-neutral reads extra/sneaky.rs"],
    );
}

/// A list entry the compiler no longer needs is refused: it would admit the
/// load, or the unread crate, before anyone writes it again.
#[test]
fn a_stale_load_or_unbuilt_entry_is_refused() {
    refused(
        "stale load",
        |fixture| {
            fixture.edit_policy(|policy| {
                policy["external_loads"].as_array_mut().unwrap().push(
                    serde_json::json!({"crate_name": "carrick-neutral", "file": "extra/sneaky.rs"}),
                );
            });
            fixture.write(
                MOVES,
                &moves(&[("external_load", "carrick-neutral", 1, REASON, 3734)]),
            );
        },
        &["stale `external_loads` entry: carrick-neutral no longer reads extra/sneaky.rs"],
    );
    refused(
        "stale unbuilt",
        |fixture| {
            fixture.edit_policy(|policy| {
                policy["gate_host_unbuilt"]
                    .as_array_mut()
                    .unwrap()
                    .push(unbuilt("carrick-neutral"));
            });
            fixture.write(
                MOVES,
                &moves(&[("gate_host_unbuilt", "carrick-neutral", 1, REASON, 3734)]),
            );
        },
        &["stale `gate_host_unbuilt` entry: carrick-neutral builds on the gate host"],
    );
}

/// Two checkouts of one tree sharing a `CARGO_TARGET_DIR` cannot read each
/// other's dep-info: one adds a load, the other is clean, and run together
/// each gets its own verdict.
#[test]
fn checkouts_sharing_a_target_directory_keep_their_own_loads() {
    let shared = tempfile::tempdir().unwrap();
    let dirty = Fixture::new();
    let clean = Fixture::new();
    dirty.write("extra/sneaky.rs", SNEAKY);
    dirty.append(
        NEUTRAL_SOURCE,
        "#[path = \"../../../extra\"]\npub mod a { pub mod sneaky; }\n",
    );
    dirty.commit();
    clean.append(NEUTRAL_SOURCE, "pub fn later() {}\n");
    clean.commit();
    let run = |fixture: &Fixture| {
        Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .arg("--root")
            .arg(fixture.path())
            .args(["neutral-debt", "--base", &fixture.base])
            .env_remove("CARRICK_AUTHORITY_BASE")
            .env("CARGO_TARGET_DIR", shared.path())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap()
    };
    for _ in 0..3 {
        let (mut dirty_run, mut clean_run) = (run(&dirty), run(&clean));
        let dirty_status = dirty_run.wait().unwrap();
        let clean_status = clean_run.wait().unwrap();
        assert!(
            !dirty_status.success(),
            "the dirty checkout must be refused"
        );
        assert!(clean_status.success(), "the clean checkout must pass");
    }
    // Deterministically: each checkout compiled into a directory of its own.
    let own: Vec<_> = std::fs::read_dir(shared.path().join("neutral-debt"))
        .expect("the load check builds under <target>/neutral-debt")
        .collect();
    assert_eq!(own.len(), 2, "{own:?}");
}

// Round 3 (#3736): layer 1's own inputs are keyed by identity, read from
// every unit, and fail closed.

/// Round 3, P0-1: a crate is its directory as well as its name, so renaming
/// a personality crate's package cannot carry it to the neutral side, and a
/// personality crate cannot leave by moving and renaming at once. A rename
/// that keeps the side moves no counter.
#[test]
fn renaming_a_personality_crate_keeps_its_side() {
    let fixture = Fixture::new();
    fixture.write(
        "crates/carrick-signal-linux/Cargo.toml",
        &manifest(
            "carrick-signal-linux",
            "[lib]\nname = \"carrick_signal_linux\"\n",
        ),
    );
    fixture.write("crates/carrick-signal-linux/src/lib.rs", "pub struct A;\n");
    fixture.edit_policy(|policy| {
        policy["personality_crates"]
            .as_array_mut()
            .unwrap()
            .push("carrick-signal-linux".into());
    });
    fixture.append(
        "crates/carrick-debtor/Cargo.toml",
        "carrick-signal-linux = { path = \"../carrick-signal-linux\" }\n",
    );
    let base = fixture.commit();
    let rename = |fixture: &Fixture, side: &str| {
        fixture.write(
            "crates/carrick-signal-linux/Cargo.toml",
            &manifest(
                "carrick-signal-lnx",
                "[lib]\nname = \"carrick_signal_linux\"\n",
            ),
        );
        fixture.write(
            "crates/carrick-debtor/Cargo.toml",
            &manifest(
                "carrick-debtor",
                "[dependencies]\ncarrick-personality-linux = { path = \"../carrick-personality-linux\" }\n\
                 carrick-signal-linux = { package = \"carrick-signal-lnx\", path = \"../carrick-signal-linux\" }\n",
            ),
        );
        fixture.edit_policy(|policy| {
            policy["personality_crates"]
                .as_array_mut()
                .unwrap()
                .retain(|name| name != "carrick-signal-linux");
            policy[side]
                .as_array_mut()
                .unwrap()
                .push("carrick-signal-lnx".into());
        });
    };
    // The reviewer's evasion: rename, delist, and add a neutral edge onto it.
    rename(&fixture, "neutral_crates");
    fixture.append(
        NEUTRAL_MANIFEST,
        "[dependencies]\ncarrick-signal-lnx = { path = \"../carrick-signal-linux\" }\n",
    );
    fixture.commit();
    let (passed, output) = fixture.check_from(&base);
    assert!(!passed, "rename to neutral: {output}");
    assert!(
        output.contains(
            "carrick-signal-lnx (was carrick-signal-linux): personality_side -> neutral_side"
        ),
        "{output}"
    );
    // Moving the directory and renaming the package at once is a
    // personality crate leaving the workspace.
    git(fixture.path(), &["reset", "-q", "--hard", &base]);
    rename(&fixture, "neutral_crates");
    std::fs::rename(
        fixture.file("crates/carrick-signal-linux"),
        fixture.file("crates/carrick-signal"),
    )
    .unwrap();
    let debtor = std::fs::read_to_string(fixture.file("crates/carrick-debtor/Cargo.toml")).unwrap();
    fixture.write(
        "crates/carrick-debtor/Cargo.toml",
        &debtor.replace("../carrick-signal-linux", "../carrick-signal"),
    );
    fixture.commit();
    let (passed, output) = fixture.check_from(&base);
    assert!(!passed, "move and rename: {output}");
    assert!(
        output.contains("carrick-signal-linux (removed): personality_side -> removed"),
        "{output}"
    );
    // A rename that keeps the side keeps its edges: nothing rises.
    git(fixture.path(), &["reset", "-q", "--hard", &base]);
    rename(&fixture, "personality_crates");
    fixture.commit();
    let (passed, output) = fixture.check_from(&base);
    assert!(passed, "rename on the personality side: {output}");
}

/// Round 3, P0-2: a build script's dep-info is read like any unit's, for
/// `build.rs` and for a custom `build = "..."`.
#[test]
fn a_build_script_load_is_read_from_its_dep_info() {
    for (case, file, tables) in [
        ("build.rs", "build.rs", ""),
        (
            "custom build script",
            "custom_build.rs",
            "build = \"custom_build.rs\"\n",
        ),
    ] {
        for (how, source) in [
            (
                "include_str",
                "const SECRET: &str = include_str!(\"../../extra/secret.txt\");\nfn main() { let _ = SECRET; }\n",
            ),
            (
                "inline path",
                "#[path = \"../../extra\"]\nmod a { pub mod sneaky; }\nfn main() { a::sneaky::sneaky(); }\n",
            ),
        ] {
            refused(
                &format!("{case} {how}"),
                |fixture| {
                    fixture.write("extra/secret.txt", "secret\n");
                    fixture.write("extra/sneaky.rs", SNEAKY);
                    let old = std::fs::read_to_string(fixture.file(NEUTRAL_MANIFEST)).unwrap();
                    fixture.write(
                        NEUTRAL_MANIFEST,
                        &old.replace(
                            "edition = \"2024\"\n",
                            &format!("edition = \"2024\"\n{tables}"),
                        ),
                    );
                    fixture.write(&format!("crates/carrick-neutral/{file}"), source);
                },
                &[if how == "include_str" {
                    "carrick-neutral reads extra/secret.txt"
                } else {
                    "carrick-neutral reads extra/sneaky.rs"
                }],
            );
        }
    }
}

/// Round 3, P0-3: under `--keep-going` a member whose library builds but
/// one of whose other units does not (a binary, a `#[cfg(test)]` arm) has
/// unread loads, so it is not built.
#[test]
fn a_crate_with_one_failing_unit_is_not_built() {
    for (case, file, source) in [
        (
            "binary",
            "crates/carrick-neutral/src/bin/mac_only.rs",
            "#[cfg(not(target_os = \"macos\"))]\ncompile_error!(\"mac only\");\n\
             #[path = \"../../../../extra\"]\nmod a { pub mod sneaky; }\nfn main() {}\n",
        ),
        (
            "unit test",
            NEUTRAL_SOURCE,
            "pub fn neutral() {}\n#[cfg(test)]\nmod t {\n    compile_error!(\"unit test fails\");\n    \
             #[path = \"../../../extra\"]\n    mod a { pub mod sneaky; }\n}\n",
        ),
    ] {
        refused(
            case,
            |fixture| {
                fixture.write("extra/sneaky.rs", SNEAKY);
                fixture.write(file, source);
            },
            &["carrick-neutral did not build on the gate host"],
        );
    }
}

/// Round 3, P0-4: a non-member git package, and a local package or
/// proc-macro behind a non-member, are external crates and codegen edges.
#[test]
fn git_and_transitive_local_packages_are_counted() {
    let remote = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(remote.path().join("src")).unwrap();
    std::fs::write(
        remote.path().join("Cargo.toml"),
        manifest("git-helper", "[workspace]\n"),
    )
    .unwrap();
    std::fs::write(
        remote.path().join("src/lib.rs"),
        "#[cfg(target_arch = \"x86_64\")]\npub fn x86_copy() -> u32 { 7 }\n",
    )
    .unwrap();
    git(remote.path(), &["init", "-q"]);
    git(remote.path(), &["add", "."]);
    git(remote.path(), &["commit", "-q", "-m", "helper"]);
    let url = format!("file://{}", remote.path().display());
    let fixture = Fixture::new();
    fixture.append(
        NEUTRAL_MANIFEST,
        &format!("[dependencies]\ngit-helper = {{ git = \"{url}\" }}\n"),
    );
    fixture.commit();
    // The gate's own runs are offline; the only remote here is a local
    // `file://` repository, which Cargo still refuses to check out offline.
    let mut command = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"));
    command.env("CARGO_NET_OFFLINE", "false");
    let (passed, output) = fixture.check_with(&fixture.base, command);
    assert!(!passed, "git dependency: must be refused\n{output}");
    for line in [
        "external_crate for carrick-neutral: 0 -> 1",
        "new: git-helper (normal, *)",
    ] {
        assert!(
            output.contains(line),
            "git dependency: missing `{line}`\n{output}"
        );
    }
    // Behind a non-member the base already depends on.
    let fixture = Fixture::new();
    exclude(&fixture, "ext");
    fixture.write("ext/a/Cargo.toml", &manifest("ext-a", ""));
    fixture.write("ext/a/src/lib.rs", "pub fn a() {}\n");
    fixture.append(
        NEUTRAL_MANIFEST,
        "[dependencies]\next-a = { path = \"../../ext/a\" }\n",
    );
    let base = fixture.commit();
    fixture.write(
        "ext/pm/Cargo.toml",
        &manifest("ext-pm", "[lib]\nproc-macro = true\n"),
    );
    fixture.write(
        "ext/pm/src/lib.rs",
        "extern crate proc_macro;\n#[proc_macro]\npub fn emit(_: proc_macro::TokenStream) -> proc_macro::TokenStream {\n    \"pub fn x86_copy() {}\".parse().unwrap()\n}\n",
    );
    fixture.write("ext/b/Cargo.toml", &manifest("ext-b", ""));
    fixture.write("ext/b/src/lib.rs", "pub fn b() {}\n");
    fixture.write(
        "ext/a/Cargo.toml",
        &manifest(
            "ext-a",
            "[dependencies]\next-pm = { path = \"../pm\" }\next-b = { path = \"../b\" }\n",
        ),
    );
    fixture.write("ext/a/src/lib.rs", "ext_pm::emit!();\npub use ext_b::b;\n");
    fixture.commit();
    let (passed, output) = fixture.check_from(&base);
    assert!(!passed, "transitive: {output}");
    for line in [
        "codegen_edge for carrick-neutral: 0 -> 1",
        "new: ext-pm via ext-a (normal, *)",
        "external_crate for carrick-neutral: 1 -> 3",
        "new: ext-b via ext-a (normal, *)",
    ] {
        assert!(output.contains(line), "missing `{line}`\n{output}");
    }
}

/// Round 3, P0-5: `external_loads` is a set of exact paths: swapping one
/// listed load for another is a new load, even though the count holds.
#[test]
fn swapping_a_listed_load_is_a_new_load() {
    let fixture = Fixture::new();
    fixture.write("docs/note.md", "a note\n");
    fixture.append(
        NEUTRAL_SOURCE,
        "pub const NOTE: &str = include_str!(\"../../../docs/note.md\");\n",
    );
    let list = |fixture: &Fixture, file: &str| {
        fixture.edit_policy(|policy| {
            policy["external_loads"] =
                serde_json::json!([{"crate_name": "carrick-neutral", "file": file}]);
        });
    };
    list(&fixture, "docs/note.md");
    let base = fixture.commit();
    fixture.write("extra/sneaky.rs", SNEAKY);
    fixture.write(
        NEUTRAL_SOURCE,
        "pub fn neutral() {}\nuse core::include as inc;\ninc!(\"../../../extra/sneaky.rs\");\n",
    );
    list(&fixture, "extra/sneaky.rs");
    fixture.commit();
    let (passed, output) = fixture.check_from(&base);
    assert!(!passed, "{output}");
    for line in [
        "external_load for carrick-neutral: 1 -> 1",
        "new: extra/sneaky.rs",
    ] {
        assert!(output.contains(line), "missing `{line}`\n{output}");
    }
    // The same swap with an admission passes.
    fixture.write(
        MOVES,
        &moves(&[("external_load", "carrick-neutral", 1, REASON, 3734)]),
    );
    fixture.commit();
    let (passed, output) = fixture.check_from(&base);
    assert!(passed, "admitted: {output}");
}

/// Round 3, P0-6: an edge's kind is part of what it is, so promoting a
/// dev-dependency onto the personality to a normal one is a new edge.
#[test]
fn promoting_a_dev_edge_to_normal_is_a_new_edge() {
    refused(
        "dev to normal",
        |fixture| {
            fixture.write(
                "crates/carrick-devonly/Cargo.toml",
                &manifest(
                    "carrick-devonly",
                    &format!("[dependencies]\ncarrick-personality-linux = {LINUX}\n"),
                ),
            );
        },
        &[
            "personality_edge for carrick-devonly: 1 -> 1",
            "new: carrick-personality-linux (normal, *)",
        ],
    );
}

/// The gate host's own unbuilt list is an admission: an entry without a
/// reason or a retiring issue is refused.
#[test]
fn an_unbuilt_entry_without_a_reason_is_refused() {
    refused(
        "no reason",
        |fixture| {
            fixture.append(NEUTRAL_SOURCE, "pub fn broken() -> u32 { \"no\" }\n");
            fixture.edit_policy(|policy| {
                policy["gate_host_unbuilt"] = serde_json::json!([
                    {"crate_name": "carrick-neutral", "reason": "", "issue": 3734}
                ]);
            });
            fixture.write(
                MOVES,
                &moves(&[("gate_host_unbuilt", "carrick-neutral", 1, REASON, 3734)]),
            );
        },
        &["`gate_host_unbuilt` entry for carrick-neutral needs a reason and a retiring issue"],
    );
}

/// A fixture whose personality re-exports `carrick-el1-abi`'s thread module
/// by glob and by name beside a type of its own, as the real one does, and
/// whose debtor also depends on `carrick-el1-abi` and on the binder.
fn reexporting_fixture() -> Fixture {
    let fixture = Fixture::new();
    fixture.add_crate(
        "carrick-el1-abi",
        "",
        "pub mod thread_lifecycle;\npub use thread_lifecycle::ThreadControlSlot;\n",
    );
    fixture.write(
        "crates/carrick-el1-abi/src/thread_lifecycle.rs",
        "pub struct ThreadControlSlot;\nimpl ThreadControlSlot { pub const fn new() -> Self { Self } }\n\
         pub struct BlockedMask;\npub enum Stage { Born }\npub struct Shadowed;\n\
         macro_rules! check { () => {}; }\ncheck!();\n",
    );
    let personality = "crates/carrick-personality-linux";
    fixture.append(
        &format!("{personality}/Cargo.toml"),
        "[dependencies]\ncarrick-el1-abi = { path = \"../carrick-el1-abi\" }\n",
    );
    fixture.append(
        &format!("{personality}/src/lib.rs"),
        "pub mod abi;\npub use abi::thread as lifecycle;\n",
    );
    fixture.write(
        &format!("{personality}/src/abi/mod.rs"),
        "pub mod thread;\npub use carrick_el1_abi::thread_lifecycle::BlockedMask as Mask;\n",
    );
    fixture.write(
        &format!("{personality}/src/abi/thread.rs"),
        "pub use carrick_el1_abi::thread_lifecycle::*;\n\
         pub struct LinuxOwned;\npub struct Shadowed;\npub type Alias = ThreadControlSlot;\n",
    );
    fixture.append(
        "crates/carrick-debtor/Cargo.toml",
        "carrick-el1-abi = { path = \"../carrick-el1-abi\" }\n\
         carrick-binder = { path = \"../carrick-binder\" }\n",
    );
    fixture
}

/// `personality_ref` for the debtor when its library holds only `source`
/// and `src/sub.rs` holds `sub`.
fn debtor_refs(fixture: &Fixture, source: &str, sub: &str) -> u64 {
    fixture.write(
        "crates/carrick-debtor/src/lib.rs",
        &format!("pub mod sub;\n{source}"),
    );
    fixture.write("crates/carrick-debtor/src/sub.rs", sub);
    fixture
        .list()
        .iter()
        .find_map(|line| line.strip_prefix("personality_ref carrick-debtor "))
        .map_or(0, |count| count.parse().unwrap())
}

/// #4319: a type `carrick-el1-abi` defines is not personality debt, whatever
/// path names it.
#[test]
fn a_neutral_type_reexported_by_the_personality_is_not_debt() {
    let fixture = reexporting_fixture();
    let mut wrong = Vec::new();
    for (case, source, sub, expected) in [
        (
            "path through a glob re-export",
            "pub fn f(_: &carrick_personality_linux::abi::thread::ThreadControlSlot) {}\n",
            "",
            0,
        ),
        (
            "associated item and enum variant",
            "pub fn f() { let _ = carrick_personality_linux::abi::thread::ThreadControlSlot::new();\n\
             let _ = carrick_personality_linux::abi::thread::Stage::Born; }\n",
            "",
            0,
        ),
        (
            "renamed re-export, and a re-exported module",
            "pub type T = (carrick_personality_linux::abi::Mask, carrick_personality_linux::lifecycle::BlockedMask);\n",
            "",
            0,
        ),
        (
            "import, and each use of the name",
            "use carrick_personality_linux::abi::thread::{BlockedMask as M, ThreadControlSlot};\n\
             pub type T = (M, ThreadControlSlot);\n",
            "",
            0,
        ),
        (
            // The #4274 report: this file names el1-abi only.
            "the defining path in a file that globs an importer",
            "use carrick_personality_linux::abi::thread::ThreadControlSlot;\n",
            "use super::*;\nuse carrick_el1_abi::ThreadControlSlot;\n\
             pub fn f(_: &ThreadControlSlot) -> ThreadControlSlot { ThreadControlSlot::new() }\n",
            0,
        ),
        (
            // The alias names the personality's own module, once.
            "through an alias of a personality module",
            "use carrick_personality_linux::abi::thread as t;\npub type T = (t::ThreadControlSlot, t::BlockedMask);\n",
            "pub type T = crate::t::Stage;\n",
            1,
        ),
    ] {
        let counted = debtor_refs(&fixture, source, sub);
        if counted != expected {
            wrong.push(format!("{case}: counted {counted}, not {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The other half of #4319: a type the personality defines still counts, by
/// the same paths, and so does every name whose definition the census cannot
/// find.
#[test]
fn a_type_the_personality_defines_is_still_debt() {
    let fixture = reexporting_fixture();
    fixture.append(
        "crates/carrick-personality-linux/src/abi/mod.rs",
        "pub mod generated;\n",
    );
    // A macro may define any name, so it hides what the glob beside it brings.
    fixture.write(
        "crates/carrick-personality-linux/src/abi/generated.rs",
        "pub use carrick_el1_abi::thread_lifecycle::*;\n\
         macro_rules! define { ($n:ident) => { pub struct $n; }; }\ndefine!(BlockedMask);\n",
    );
    // A neutral crate between two exempt ones hands the personality back.
    fixture.add_crate(
        "carrick-mid",
        "[dependencies]\ncarrick-personality-linux = { path = \"../carrick-personality-linux\" }\n",
        "pub use carrick_personality_linux::A as Hidden;\npub struct Plain;\n",
    );
    fixture.append(
        "crates/carrick-binder/Cargo.toml",
        "carrick-mid = { path = \"../carrick-mid\" }\n",
    );
    fixture.append(
        "crates/carrick-binder/src/lib.rs",
        "pub use carrick_mid::{self as mid, Hidden, Plain};\n",
    );
    let mut wrong = Vec::new();
    for (case, source, sub, expected) in [
        (
            "the personality's own type beside the glob",
            "pub type T = carrick_personality_linux::abi::thread::LinuxOwned;\n",
            "",
            1,
        ),
        (
            "import, and each use of the name",
            "use carrick_personality_linux::abi::thread::{LinuxOwned, ThreadControlSlot};\n\
             pub type T = (LinuxOwned, ThreadControlSlot);\n",
            "use super::*;\npub type U = (LinuxOwned, ThreadControlSlot);\n",
            3,
        ),
        (
            "an own type that shadows the glob's",
            "pub type T = carrick_personality_linux::abi::thread::Shadowed;\n",
            "",
            1,
        ),
        (
            "a type alias the personality defines",
            "pub type T = carrick_personality_linux::abi::thread::Alias;\n",
            "",
            1,
        ),
        (
            "through an alias of a personality module",
            "use carrick_personality_linux::abi::thread as t;\npub type T = t::LinuxOwned;\n",
            "",
            2,
        ),
        (
            "a glob of a personality module",
            "pub use carrick_personality_linux::abi::thread::*;\n",
            "",
            1,
        ),
        (
            "a name a macro may define",
            "pub type T = carrick_personality_linux::abi::generated::BlockedMask;\n",
            "",
            1,
        ),
        (
            "a name nothing defines",
            "pub type T = carrick_personality_linux::abi::thread::Missing;\n",
            "",
            1,
        ),
        (
            "a neutral crate's re-export of the personality, and its own type",
            "pub type T = (carrick_binder::Hidden, carrick_binder::mid::Hidden, carrick_binder::Plain);\n",
            "",
            2,
        ),
    ] {
        let counted = debtor_refs(&fixture, source, sub);
        if counted != expected {
            wrong.push(format!("{case}: counted {counted}, not {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

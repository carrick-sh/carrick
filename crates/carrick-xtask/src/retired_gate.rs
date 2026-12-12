//! PR-time check for gated tests dropped or renamed without a declaration.
//!
//! The receipt gate (`ci_receipt`) reads a test that vanished from the
//! candidate as `missing:` unless `.github/retired-tests/` declares it.
//! That fires after landing, on main. This check runs the same source scanner
//! and lane metadata over the merge base and the head instead, so the PR that
//! drops the test fails its own CI and is told which entry file to add.
//!
//! Presence is by `(test binary, module path::fn name)`, the identity a
//! receipt records and each `.github/retired-tests/<name>.toml` file declares. The binary is the cargo target
//! whose `mod` tree holds the test, not a directory name. A test moved to
//! another module of its binary therefore reads as dropped, as the receipt
//! gate reads it.

use crate::ci_receipt::{
    CrateTestInventory, LEGACY_RETIRED_TESTS_PATH, RETIRED_TESTS_DIR, ReceiptError, RetiredTest,
    is_receipt_graded_lane, load_retired_tests, retired_test_filename, tree_has_macro_tests,
    tree_test_inventory,
};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, clap::Args)]
pub struct RetiredTestsArgs {
    /// Revision to compare against; the merge base with `--head` is used, so
    /// tests main removed after the PR branched are not charged to the PR.
    /// Absent or empty skips the check, like `authority-debt --base`.
    #[arg(long, env = "CARRICK_AUTHORITY_BASE")]
    pub base: Option<String>,
    /// Head revision whose tree is checked.
    #[arg(long, default_value = "HEAD")]
    pub head: String,
}

/// A gated test present in the base and absent from the head, undeclared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndeclaredRetirement {
    pub bin: String,
    pub test: String,
    pub lane: String,
}

impl UndeclaredRetirement {
    fn filename(&self) -> String {
        retired_test_filename(&format!("{}::{}", self.bin, self.test))
    }

    fn entry(&self) -> String {
        format!(
            "test = \"{}::{}\"\nreason = \"<why it was renamed or removed>\"\npr = <this PR number>\n# replaced_by = \"{}::<new name>\"   # when renamed",
            self.bin, self.test, self.bin
        )
    }
}

/// A retired-test declaration identified by its declared test path and PR number.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeclaredRetirement {
    pub test: String,
    pub pr: u64,
}

/// Result of comparing base and head test inventories against head's
/// `.github/retired-tests/` declarations.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RetiredGateReport {
    /// Receipt-graded tests present in base and absent in head without a
    /// declaration under `.github/retired-tests/` (blocking failure).
    pub undeclared: Vec<UndeclaredRetirement>,
    /// Declarations whose test still exists in head source (blocking
    /// failure, matching `ci_receipt::diff_with_retired`).
    pub still_present: Vec<DeclaredRetirement>,
    /// Declarations whose test is absent in both base and head source
    /// (non-blocking warning, matching `ci_receipt::diff_with_retired`; hosted
    /// CI cannot cheaply determine the newest receipted `main` ancestor per
    /// lane, so a declaration may still be needed against an older receipted
    /// baseline).
    pub stale: Vec<DeclaredRetirement>,
}

impl RetiredGateReport {
    /// Whether any blocking violation was found. Stale declarations warn
    /// without failing `ci-ok`.
    pub fn has_blocking_failures(&self) -> bool {
        !self.undeclared.is_empty() || !self.still_present.is_empty()
    }
}

/// Pure comparison of base and head inventories against head's declarations.
pub fn compare(
    base: &[CrateTestInventory],
    head: &[CrateTestInventory],
    retired: &[RetiredTest],
    warnings: &mut Vec<String>,
) -> RetiredGateReport {
    let in_base: BTreeSet<&(String, String)> = base.iter().flat_map(|c| c.tests.keys()).collect();
    let in_head: BTreeSet<&(String, String)> = head.iter().flat_map(|c| c.tests.keys()).collect();
    let declared: BTreeSet<(String, String)> = retired
        .iter()
        .filter_map(|entry| {
            let (bin, path) = entry.test.split_once("::")?;
            Some((bin.to_string(), path.to_string()))
        })
        .collect();
    let mut undeclared = Vec::new();
    let mut generators: Vec<&str> = Vec::new();
    for krate in base {
        if krate.unresolved.is_some() {
            generators.push(krate.crate_name.as_str());
        }
        for (key, lane) in &krate.tests {
            if !is_receipt_graded_lane(lane) || in_head.contains(key) || declared.contains(key) {
                continue;
            }
            undeclared.push(UndeclaredRetirement {
                bin: key.0.clone(),
                test: key.1.clone(),
                lane: lane.clone(),
            });
        }
    }
    if !generators.is_empty() {
        warnings.push(format!(
            "tests generated by macros or #[path] modules are not inventoried in {} crate(s): {}",
            generators.len(),
            generators.join(", ")
        ));
    }
    undeclared.sort_by(|a, b| (&a.bin, &a.test).cmp(&(&b.bin, &b.test)));
    undeclared.dedup();

    let mut still_present = Vec::new();
    let mut stale = Vec::new();
    for entry in retired {
        let Some((bin, path)) = entry.test.split_once("::") else {
            continue;
        };
        let key = (bin.to_string(), path.to_string());
        if in_head.contains(&key) {
            still_present.push(DeclaredRetirement {
                test: entry.test.clone(),
                pr: entry.pr,
            });
        } else if !in_base.contains(&key) {
            stale.push(DeclaredRetirement {
                test: entry.test.clone(),
                pr: entry.pr,
            });
        }
    }
    still_present.sort();
    still_present.dedup();
    stale.sort();
    stale.dedup();

    RetiredGateReport {
        undeclared,
        still_present,
        stale,
    }
}

/// Pure comparison of two inventories against a set of declared retirements.
pub fn undeclared(
    base: &[CrateTestInventory],
    head: &[CrateTestInventory],
    declared: &BTreeSet<(String, String)>,
    warnings: &mut Vec<String>,
) -> Vec<UndeclaredRetirement> {
    let retired: Vec<RetiredTest> = declared
        .iter()
        .map(|(bin, test)| RetiredTest {
            test: format!("{bin}::{test}"),
            reason: String::new(),
            replaced_by: None,
            pr: 1,
        })
        .collect();
    compare(base, head, &retired, warnings).undeclared
}

fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>, ReceiptError> {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|e| ReceiptError::Retired(format!("git unavailable: {e}")))?;
    if !out.status.success() {
        return Err(ReceiptError::Retired(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

/// Extract the test-bearing paths of `rev` into `dest` (no worktree, no
/// checkout state touched).
fn extract(root: &Path, rev: &str, dest: &Path) -> Result<(), ReceiptError> {
    // Only paths that exist at `rev`: `git archive` rejects a missing pathspec.
    let wanted = [
        "crates",
        "conformance-probes",
        "tests",
        "src",
        RETIRED_TESTS_DIR,
        LEGACY_RETIRED_TESTS_PATH,
    ];
    let mut paths = Vec::new();
    for path in wanted {
        if !git(root, &["ls-tree", "--name-only", rev, "--", path])?.is_empty() {
            paths.push(path);
        }
    }
    let mut archive = Command::new("git");
    archive
        .args(["archive", rev, "--"])
        .args(&paths)
        .current_dir(root)
        .stdout(Stdio::piped());
    let mut child = archive
        .spawn()
        .map_err(|e| ReceiptError::Retired(format!("git archive: {e}")))?;
    let tar = Command::new("tar")
        .args(["-x", "-C"])
        .arg(dest)
        .stdin(
            child
                .stdout
                .take()
                .ok_or_else(|| ReceiptError::Retired("git archive: no stdout".into()))?,
        )
        .status()
        .map_err(|e| ReceiptError::Retired(format!("tar: {e}")))?;
    let archived = child
        .wait()
        .map_err(|e| ReceiptError::Retired(format!("git archive: {e}")))?;
    if !tar.success() || !archived.success() {
        return Err(ReceiptError::Retired(format!("cannot extract {rev}")));
    }
    Ok(())
}

pub fn run(root: &Path, args: &RetiredTestsArgs) -> Result<(), ReceiptError> {
    let resolve = |rev: &str| -> Result<String, ReceiptError> {
        let out = git(
            root,
            &["rev-parse", "--verify", &format!("{rev}^{{commit}}")],
        )?;
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    };
    let Some(requested) = args
        .base
        .as_deref()
        .map(str::trim)
        .filter(|b| !b.is_empty())
    else {
        println!("retired-tests: no base provided; check not applicable");
        return Ok(());
    };
    let head = resolve(&args.head)?;
    let base = resolve(requested)?;
    let base = String::from_utf8_lossy(&git(root, &["merge-base", &base, &head])?)
        .trim()
        .to_string();
    if base == head {
        println!("retired-tests: head is the base; nothing to compare");
        return Ok(());
    }
    let io = |e: std::io::Error| ReceiptError::Retired(format!("tempdir: {e}"));
    let base_dir = tempfile::tempdir().map_err(io)?;
    let head_dir = tempfile::tempdir().map_err(io)?;
    extract(root, &base, base_dir.path())?;
    extract(root, &head, head_dir.path())?;
    let retired = load_retired_tests(head_dir.path())?;
    let base_inventory = tree_test_inventory(base_dir.path())?;
    let head_inventory = tree_test_inventory(head_dir.path())?;
    let mut warnings = Vec::new();
    let mut report = compare(&base_inventory, &head_inventory, &retired, &mut warnings);
    // If a base crate has macro-generated tests outside the attributed
    // inventory, confirm staleness with `ci_receipt::tree_has_macro_tests` so a
    // legitimate retirement of a macro-generated test does not emit a stale warning.
    if base_inventory.iter().any(|k| k.unresolved.is_some()) && !report.stale.is_empty() {
        let stale_queries: Vec<(&str, &str)> = report
            .stale
            .iter()
            .filter_map(|d| d.test.split_once("::"))
            .collect();
        if !stale_queries.is_empty() {
            let macro_present = tree_has_macro_tests(base_dir.path(), &stale_queries)?;
            report.stale.retain(|decl| {
                let Some((bin, test_path)) = decl.test.split_once("::") else {
                    return true;
                };
                !macro_present.contains(&(bin.to_string(), test_path.to_string()))
            });
        }
    }
    for decl in &report.stale {
        warnings.push(format!(
            "stale retired-test declaration '{}' (PR #{}): test is absent in both base {} and head {}; prune once receipted baselines have rolled past it",
            decl.test,
            decl.pr,
            &base[..12],
            &head[..12]
        ));
    }
    for warning in &warnings {
        println!("WARNING: {warning}");
    }
    if !report.has_blocking_failures() {
        println!("retired-tests: no gated test dropped or renamed without a declaration");
        return Ok(());
    }
    let mut sections = Vec::new();
    if !report.undeclared.is_empty() {
        let mut message = format!(
            "{} gated test(s) exist at base {} but not at head {} and have no entry under {RETIRED_TESTS_DIR}/; main's receipt gate would read them as `missing:`.\nAdd one file per test:\n",
            report.undeclared.len(),
            &base[..12],
            &head[..12]
        );
        for m in &report.undeclared {
            message.push_str(&format!(
                "\n  {RETIRED_TESTS_DIR}/{} (lane {})\n{}\n",
                m.filename(),
                m.lane,
                m.entry()
                    .lines()
                    .map(|l| format!("    {l}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            ));
        }
        sections.push(message);
    }
    if !report.still_present.is_empty() {
        let mut message = format!(
            "{} retired-test declaration(s) under {RETIRED_TESTS_DIR}/ still exist in head {} source:\n",
            report.still_present.len(),
            &head[..12]
        );
        for decl in &report.still_present {
            message.push_str(&format!("\n  {} (PR #{})", decl.test, decl.pr));
        }
        message.push('\n');
        sections.push(message);
    }
    let mut combined = sections.join("\n");
    combined.push_str("\nSee docs/ci/mac-hvf-runner.md, \"Retiring or renaming gated tests\".");
    Err(ReceiptError::Retired(combined))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn krate(tests: &[(&str, &str, &str)]) -> CrateTestInventory {
        CrateTestInventory {
            crate_name: "demo".into(),
            tests: tests
                .iter()
                .map(|(b, t, l)| ((b.to_string(), t.to_string()), l.to_string()))
                .collect(),
            unresolved: None,
        }
    }

    #[test]
    fn a_renamed_gated_test_is_reported_until_declared() {
        let base = [krate(&[
            ("kvm_bin", "old", "kvm"),
            ("kvm_bin", "kept", "kvm"),
        ])];
        let head = [krate(&[
            ("kvm_bin", "new", "kvm"),
            ("kvm_bin", "kept", "kvm"),
        ])];
        let mut warnings = Vec::new();
        let missing = undeclared(&base, &head, &BTreeSet::new(), &mut warnings);
        assert_eq!(
            missing,
            [UndeclaredRetirement {
                bin: "kvm_bin".into(),
                test: "old".into(),
                lane: "kvm".into()
            }]
        );
        assert!(missing[0].entry().contains("test = \"kvm_bin::old\""));
        let declared = BTreeSet::from([("kvm_bin".to_string(), "old".to_string())]);
        assert!(undeclared(&base, &head, &declared, &mut warnings).is_empty());
    }

    #[test]
    fn manual_lane_tests_are_not_gated() {
        let base = [krate(&[("hw", "needs_hardware", "manual")])];
        let mut warnings = Vec::new();
        assert!(undeclared(&base, &[krate(&[])], &BTreeSet::new(), &mut warnings).is_empty());
    }

    #[test]
    fn a_test_moved_to_another_binary_needs_a_declaration() {
        let base = [krate(&[("a", "t", "host")])];
        let head = [krate(&[("b", "t", "host")])];
        let mut warnings = Vec::new();
        assert_eq!(
            undeclared(&base, &head, &BTreeSet::new(), &mut warnings).len(),
            1
        );
    }

    #[test]
    fn soft_x86_lane_tests_are_not_gated() {
        let base = [krate(&[("soft", "soft_only", "soft-x86")])];
        let mut warnings = Vec::new();
        assert!(undeclared(&base, &[krate(&[])], &BTreeSet::new(), &mut warnings).is_empty());
    }

    #[test]
    fn compare_separates_blocking_still_present_from_warning_only_stale() {
        let base = [krate(&[
            ("kvm_bin", "retired_ok", "kvm"),
            ("kvm_bin", "still_here", "kvm"),
        ])];
        let head = [krate(&[("kvm_bin", "still_here", "kvm")])];
        let retired = vec![
            RetiredTest {
                test: "kvm_bin::retired_ok".into(),
                reason: "ok".into(),
                replaced_by: None,
                pr: 1,
            },
            RetiredTest {
                test: "kvm_bin::ghost".into(),
                reason: "stale".into(),
                replaced_by: None,
                pr: 2,
            },
            RetiredTest {
                test: "kvm_bin::still_here".into(),
                reason: "premature".into(),
                replaced_by: None,
                pr: 3,
            },
        ];
        let mut warnings = Vec::new();
        let report = compare(&base, &head, &retired, &mut warnings);
        assert!(report.undeclared.is_empty());
        assert_eq!(
            report.still_present,
            [DeclaredRetirement {
                test: "kvm_bin::still_here".into(),
                pr: 3,
            }]
        );
        assert_eq!(
            report.stale,
            [DeclaredRetirement {
                test: "kvm_bin::ghost".into(),
                pr: 2,
            }]
        );
        assert!(report.has_blocking_failures());

        let stale_only = compare(&base, &head, &retired[..2], &mut warnings);
        assert!(stale_only.undeclared.is_empty());
        assert!(stale_only.still_present.is_empty());
        assert_eq!(stale_only.stale.len(), 1);
        assert!(!stale_only.has_blocking_failures());
    }
}

use super::*;

const HEAD: &str = "1111111111111111111111111111111111111111";
const OTHER: &str = "2222222222222222222222222222222222222222";

/// A committed tree: one test source, a doc naming a test it doesn't
/// define, and one mutant script.
fn repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("crates/demo/src")).unwrap();
    std::fs::create_dir_all(root.join("scripts/mutants")).unwrap();
    std::fs::create_dir_all(root.join("notes")).unwrap();
    std::fs::create_dir_all(root.join("crates/demo/tests")).unwrap();
    std::fs::write(
        root.join("crates/demo/tests/demo_kvm_run.rs"),
        "#[test]\nfn a_binary_test_runs() {}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("crates/demo/src/lib.rs"),
        "#[test]\nfn a_sibling_never_reaches_a_staged_leaf() {}\n#[test]\nfn expose_restores_the_word() {}\n// only_in_a_comment\n",
    )
    .unwrap();
    std::fs::write(root.join("notes/notes.md"), "fn only_in_docs\n").unwrap();
    std::fs::write(
        root.join("scripts/mutants/3232.sh"),
        "#!/bin/sh\ncase \"$1\" in\n  A1) sed -i s/x/y/ f ;;\n  X2-live) sed -i s/y/z/ f ;;\n  serving-forward) sed -i s/z/w/ f ;;\nesac\n",
    )
    .unwrap();
    std::fs::write(root.join("notes/mutants.sh"), "A1\n").unwrap();
    for argv in [
        &["init", "-q"][..],
        &["-c", "user.name=t", "-c", "user.email=t@t", "add", "."],
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "fixture",
        ],
    ] {
        command::run_checked("git", argv, Some(root)).unwrap();
    }
    dir
}

fn info(head: &str, conclusion: Option<&str>) -> RunInfo {
    RunInfo {
        head_sha: head.to_owned(),
        conclusion: conclusion.map(str::to_owned),
    }
}

fn runs() -> FileRunHeads {
    FileRunHeads(BTreeMap::from([
        (46221565793, info(HEAD, Some("success"))),
        (46221563994, info(HEAD, Some("failure"))),
        (46208427285, info(OTHER, Some("failure"))),
        (46200000001, info(HEAD, None)),
    ]))
}

fn checked(body: &str) -> (Vec<ClaimTable>, Vec<Finding>) {
    let dir = repo();
    let tree = GitTree {
        root: dir.path(),
        rev: "HEAD",
    };
    check(body, HEAD, &tree, &runs()).unwrap()
}

fn findings(body: &str) -> Vec<Finding> {
    checked(body).1
}

const TABLE: &str =
    "| # | Claim | Witness | Mutant | Lane | Evidence |\n|---|---|---|---|---|---|\n";

/// One row under the standard header, after a `Mutant script:` line; the
/// row is on line 5.
fn row(cells: &str) -> String {
    format!("Mutant script: `scripts/mutants/3232.sh`\n\n{TABLE}| 1 | {cells} |\n")
}

/// The known answer's fixed body: every row describes the head.
const FIXED: &str = "\
**What changed:** a relink stages its destination.

Mutant script: `scripts/mutants/3232.sh`

| # | Claim | Witness | Mutant | Lane | Evidence |
|---|---|---|---|---|---|
| 1 | A sibling never reaches a staged leaf | `demo::a_sibling_never_reaches_a_staged_leaf` | `A1` (stage live) | aarch64 soft, x86 KVM | run 46221565793 |
| 2 | The expose restores the word | `expose_restores_the_word`, red on `f465a701f`'s parent | `X2-live` | x86 KVM | runs 46221565793 and 46221563994; red on base run 46208427285 |
";

/// The same body gone stale: a renamed test, an uncommitted mutant, a run on
/// an earlier head, and an owed row.
const STALE: &str = "\
Mutant script: `scripts/mutants/3232.sh`

| # | Claim | Witness | Mutant | Lane | Evidence |
|---|---|---|---|---|---|
| 1 | A sibling never reaches a staged leaf | `a_sibling_never_reaches_a_relinked_destination` | `A1` | aarch64 | run 46208427285 |
| 2 | The expose restores the word | `expose_restores_the_word` | `A4` | x86 KVM | run 46221565793 |
| 3 | A refused relink stores nothing | no witness yet | named mutant still to add | both | owed |
";

#[test]
fn a_fixed_body_passes_with_every_row_checked() {
    let (tables, found) = checked(FIXED);
    assert_eq!(found, Vec::<Finding>::new());
    assert_eq!(tables.len(), 1);
    assert_eq!(tables[0].rows.len(), 2);
}

#[test]
fn a_stale_body_names_every_gap() {
    assert_eq!(
        findings(STALE),
        vec![
            Finding::WitnessNotAtHead {
                line: 5,
                name: "a_sibling_never_reaches_a_relinked_destination".into(),
            },
            Finding::RunNotOnHead {
                line: 5,
                run: 46208427285,
                head_sha: OTHER.into(),
            },
            Finding::MutantNotInScript {
                line: 6,
                id: "A4".into(),
            },
            Finding::Owed {
                line: 7,
                column: Column::Witness,
                phrase: "no witness yet".into(),
            },
            Finding::Owed {
                line: 7,
                column: Column::Mutant,
                phrase: "still to add".into(),
            },
            Finding::Owed {
                line: 7,
                column: Column::Evidence,
                phrase: "owed".into(),
            },
            Finding::EvidenceCitesNothing { line: 7 },
            Finding::NoWitness { line: 7 },
            Finding::NoMutantId { line: 7 },
        ]
    );
}

#[test]
fn a_run_on_an_earlier_head_is_advisory_and_the_rest_are_not() {
    let found = findings(STALE);
    let advisory: Vec<&Finding> = found.iter().filter(|f| f.advisory()).collect();
    assert_eq!(
        advisory,
        vec![&Finding::RunNotOnHead {
            line: 5,
            run: 46208427285,
            head_sha: OTHER.into(),
        }]
    );
}

#[test]
fn a_body_with_no_claim_table_has_nothing_to_check() {
    let (tables, found) = checked("| Step | Result |\n|---|---|\n| fmt | ok |\n");
    assert!(tables.is_empty());
    assert!(found.is_empty());
}

#[test]
fn the_three_column_table_misses_its_lane_and_evidence() {
    let body = "\
Mutant script: `scripts/mutants/3232.sh`

| Claim | Witness | Mutant it catches |
|---|---|---|
| The expose restores the word | `expose_restores_the_word` | `A1` |
";
    assert_eq!(
        findings(body),
        vec![
            Finding::MissingColumn {
                line: 3,
                column: Column::Lane,
            },
            Finding::MissingColumn {
                line: 3,
                column: Column::Evidence,
            },
        ]
    );
}

#[test]
fn headers_match_by_word() {
    let body = "\
Mutant script: `scripts/mutants/3232.sh`

| Claim | Witness | Mutation the witness catches | ISA / Lane | Evidence | Evidence (more) |
|---|---|---|---|---|---|
| c | `expose_restores_the_word` | `A1` | x86 | run 46221565793 | run 46208427285 |
";
    assert_eq!(
        findings(body),
        vec![Finding::DuplicateColumn {
            line: 3,
            column: Column::Evidence,
        }]
    );
    assert_eq!(Column::of_header("Claimant"), None);
    assert_eq!(Column::of_header("Witnesses"), Some(Column::Witness));
}

#[test]
fn a_mutant_script_must_be_a_committed_file_under_scripts() {
    let rows =
        format!("{TABLE}| 1 | c | `expose_restores_the_word` | `A1` | x86 | run 46221565793 |\n");
    assert_eq!(findings(&rows), vec![Finding::NoMutantScript]);
    let missing = format!("Mutant script: `scripts/mutants/9999.sh`\n\n{rows}");
    assert_eq!(
        findings(&missing),
        vec![
            Finding::MutantScriptMissing {
                path: "scripts/mutants/9999.sh".into(),
            },
            Finding::MutantNotInScript {
                line: 5,
                id: "A1".into(),
            },
        ]
    );
    // A directory's listing would read as mutant ids.
    let directory = format!("Mutant script: `scripts/mutants`\n\n{rows}");
    assert_eq!(
        findings(&directory),
        vec![
            Finding::MutantScriptMissing {
                path: "scripts/mutants".into(),
            },
            Finding::MutantNotInScript {
                line: 5,
                id: "A1".into(),
            },
        ]
    );
    let outside = format!("Mutant script: `notes/mutants.sh`\n\n{rows}");
    assert_eq!(
        findings(&outside),
        vec![
            Finding::MutantScriptOutsideScripts {
                path: "notes/mutants.sh".into(),
            },
            Finding::MutantNotInScript {
                line: 5,
                id: "A1".into(),
            },
        ]
    );
}

#[test]
fn a_witness_must_be_a_rust_fn_not_a_comment_or_doc() {
    assert_eq!(
        findings(&row(
            "c | `only_in_a_comment`, `only_in_docs` | `A1` | x86 | run 46221565793"
        )),
        vec![
            Finding::WitnessNotAtHead {
                line: 5,
                name: "only_in_a_comment".into(),
            },
            Finding::WitnessNotAtHead {
                line: 5,
                name: "only_in_docs".into(),
            },
        ]
    );
}

#[test]
fn brace_and_path_witnesses_name_each_test() {
    assert_eq!(
        findings(&row(
            "c | `crates/demo/src/lib.rs::{expose_restores_the_word, renamed_away}` | `A1` | x86 | run 46221565793"
        )),
        vec![Finding::WitnessNotAtHead {
            line: 5,
            name: "renamed_away".into(),
        }]
    );
}

#[test]
fn backticked_code_is_neither_a_witness_nor_a_mutant_id() {
    assert_eq!(
        findings(&row(
            "c | `Forward` and `T` | `Forward` | x86 | run 46221565793"
        )),
        vec![
            Finding::NoWitness { line: 5 },
            Finding::NoMutantId { line: 5 }
        ]
    );
}

#[test]
fn an_unknown_or_unfinished_run_and_an_empty_lane_are_findings() {
    assert_eq!(
        findings(&row(
            "c | `expose_restores_the_word` | `A1` | — | https://github.com/carrick-sh/carrick/actions/runs/40000000001, run 46200000001"
        )),
        vec![
            Finding::EmptyCell {
                line: 5,
                column: Column::Lane,
            },
            Finding::RunUnknown {
                line: 5,
                run: 40000000001,
            },
            Finding::RunNotFinished {
                line: 5,
                run: 46200000001,
            },
        ]
    );
}

#[test]
fn evidence_must_cite_something() {
    assert_eq!(
        findings(&row(
            "c | `expose_restores_the_word` | `A1` | x86 | it passed"
        )),
        vec![Finding::EvidenceCitesNothing { line: 5 }]
    );
    for cites in [
        "the comment https://github.com/carrick-sh/carrick/pull/1#issuecomment-1",
        "green at `a4a0ec89b`",
    ] {
        assert_eq!(
            findings(&row(&format!(
                "c | `expose_restores_the_word` | `A1` | x86 | {cites}"
            ))),
            Vec::<Finding>::new()
        );
    }
}

#[test]
fn a_witness_may_be_a_run_on_the_head() {
    assert_eq!(
        findings(&row(
            "The dispatch interleaves | run 46221565793 `ab.tsv` | `A1` | hosted x86 | run 46221565793"
        )),
        Vec::<Finding>::new()
    );
}

/// A `base run` shows another commit: it never stands in for the witness,
/// and it must exist. A linked base run keeps its exemption.
#[test]
fn a_base_run_never_witnesses_the_head_and_must_exist() {
    let body = "\
Mutant script: `scripts/mutants/3232.sh`

| # | Claim | Witness | Mutant | Lane | Evidence |
|---|---|---|---|---|---|
| 1 | c | base run 46208427285 | `A1` | x86 | see base run 46208427285 |
| 2 | c | `expose_restores_the_word` | `A1` | x86 | red on base run 40000000002 |
| 3 | c | `expose_restores_the_word` | `A1` | x86 | base run [46208427285](https://github.com/carrick-sh/carrick/actions/runs/46208427285) |
";
    assert_eq!(
        findings(body),
        vec![
            Finding::NoWitness { line: 5 },
            Finding::RunUnknown {
                line: 6,
                run: 40000000002,
            },
        ]
    );
}

#[test]
fn owed_as_a_status_is_a_finding_and_as_a_domain_word_is_not() {
    assert_eq!(
        findings(&row(
            "c | `expose_restores_the_word` | `A1` | x86 | run 46221565793 settles the owed return"
        )),
        Vec::<Finding>::new()
    );
    assert_eq!(
        findings(&row(
            "c | `expose_restores_the_word` | `A1` | x86 | run 46221565793; ARM half still owed"
        )),
        vec![Finding::Owed {
            line: 5,
            column: Column::Evidence,
            phrase: "still owed".into(),
        }]
    );
}

#[test]
fn backticked_owed_names_and_pipes_stay_in_their_cell() {
    assert_eq!(
        findings(&row(
            "`a | b` stays one cell | `expose_restores_the_word` | `A1` | `owed` lane | run 46221565793"
        )),
        Vec::<Finding>::new()
    );
}

/// GitHub renders a table with no outer pipes, and one in a blockquote, so
/// both are checked; a fenced example is not a table.
#[test]
fn unpiped_and_quoted_tables_are_checked_and_fenced_examples_are_not() {
    let unpiped = "\
Mutant script: `scripts/mutants/3232.sh`

Claim | Witness | Mutant | Lane | Evidence
---|---|---|---|---
A sibling never reaches a staged leaf | `renamed_away` | `A1` | aarch64 | run 46221565793
";
    assert_eq!(
        findings(unpiped),
        vec![Finding::WitnessNotAtHead {
            line: 5,
            name: "renamed_away".into(),
        }]
    );
    let quoted = unpiped
        .replace("\nClaim", "\n> Claim")
        .replace("\n---", "\n> ---")
        .replace("\nA sibling", "\n> A sibling");
    assert_eq!(findings(&quoted), findings(unpiped));
    let (tables, found) = checked(&format!("```markdown\n{unpiped}```\n"));
    assert!(tables.is_empty());
    assert!(found.is_empty());
    // The PR template's example sits in an HTML comment, which GitHub
    // doesn't render; a table after it keeps its line numbers.
    let (tables, found) = checked(&format!("<!-- example:\n{unpiped}-->\n{unpiped}"));
    assert_eq!(tables.len(), 1);
    assert_eq!(
        found,
        vec![Finding::WitnessNotAtHead {
            line: 12,
            name: "renamed_away".into(),
        }]
    );
}

#[test]
fn too_many_runs_stop_before_any_lookup() {
    let many: Vec<String> = (0..=MAX_RUNS)
        .map(|i| format!("run {}", 40000000100 + i))
        .collect();
    assert_eq!(
        findings(&row(&format!(
            "c | `expose_restores_the_word` | `A1` | x86 | {}",
            many.join("; ")
        ))),
        vec![Finding::TooManyRuns { runs: MAX_RUNS + 1 }]
    );
}

#[test]
fn findings_are_warnings_until_the_announced_cutoff() {
    assert_eq!(ENFORCE_FROM_UNIX, None);
    assert!(!enforced_at(u64::MAX));
}

#[test]
fn cited_runs_reads_lists_links_and_base_runs() {
    let patterns = Patterns::new().unwrap();
    assert_eq!(
        patterns.cited_runs(
            "runs 46221565793, 46221563994 and 46208427285; base run 46210122531; [the A/B](https://github.com/carrick-sh/carrick/actions/runs/46210125106)"
        ),
        vec![
            CitedRun {
                id: 46221565793,
                base: false
            },
            CitedRun {
                id: 46221563994,
                base: false
            },
            CitedRun {
                id: 46208427285,
                base: false
            },
            CitedRun {
                id: 46210122531,
                base: true
            },
            CitedRun {
                id: 46210125106,
                base: false
            },
        ]
    );
    assert_eq!(patterns.cited_runs("run 3 of 20"), Vec::new());
}

/// The PR template's commented example names `scripts/...` on a
/// `Mutant script:` line; GitHub doesn't render it, so it is no script.
#[test]
fn the_pr_templates_comment_is_not_a_mutant_script() {
    let template = include_str!("../../../../.github/pull_request_template.md");
    assert!(template.contains("Mutant script: `scripts/...`"));
    let body = format!(
        "{}\n{FIXED}",
        template.replace("Closes #\n", "Closes #3288\n")
    );
    assert_eq!(findings(&body), Vec::<Finding>::new());
}

/// A test binary or module says where the test lives, and a helper or field
/// beside a resolved test is context; a path span is still a test name, and
/// a cell with no test `fn` still fails.
#[test]
fn modules_and_helpers_beside_a_test_are_not_witnesses() {
    assert_eq!(
        findings(&row(
            "c | `demo_kvm_run::a_binary_test_runs` in `demo_kvm_run`, counting `refused_ops` | `A1` | x86 | run 46221565793"
        )),
        Vec::<Finding>::new()
    );
    assert_eq!(
        findings(&row(
            "c | `expose_restores_the_word`, `demo::renamed_away` | `A1` | x86 | run 46221565793"
        )),
        vec![Finding::WitnessNotAtHead {
            line: 5,
            name: "renamed_away".into(),
        }]
    );
    assert_eq!(
        findings(&row("c | `refused_ops` | `A1` | x86 | run 46221565793")),
        vec![Finding::WitnessNotAtHead {
            line: 5,
            name: "refused_ops".into(),
        }]
    );
    assert_eq!(
        findings(&row("c | `demo_kvm_run` | `A1` | x86 | run 46221565793")),
        vec![Finding::NoWitness { line: 5 }]
    );
}

/// A digitless id counts when the script has it as a whole word.
#[test]
fn a_digitless_mutant_id_in_the_script_names_the_mutant() {
    assert_eq!(
        findings(&row(
            "c | `expose_restores_the_word` | `serving-forward` | x86 | run 46221565793"
        )),
        Vec::<Finding>::new()
    );
    assert_eq!(
        findings(&row(
            "c | `expose_restores_the_word` | `serving-backward` | x86 | run 46221565793"
        )),
        vec![Finding::NoMutantId { line: 5 }]
    );
}

/// In warn-only mode a `git` or `gh` failure is a warning and the step
/// passes; once enforced it fails the step. The warning is one line: a
/// failed command's error carries its stdout and stderr on lines of their
/// own, and an unescaped line there could start a workflow command.
#[test]
fn an_infrastructure_error_warns_until_enforced() {
    let dir = repo();
    let tree = GitTree {
        root: dir.path(),
        rev: "no-such-revision",
    };
    let failed = || {
        check(
            &row("c | `expose_restores_the_word` | `A1` | x86 | run 46221565793"),
            HEAD,
            &tree,
            &runs(),
        )
    };
    assert!(matches!(failed(), Err(ClaimTableError::Command(_))));
    let mut out = Vec::new();
    assert!(report(failed(), HEAD, false, &mut out).is_ok());
    let out = String::from_utf8(out).unwrap();
    assert!(
        out.starts_with("::warning title=Claim table::the check could not run: "),
        "{out}"
    );
    let Err(error) = failed() else {
        unreachable!("checked above")
    };
    assert!(error.to_string().contains('\n'), "{error}");
    assert!(
        out.ends_with('\n') && out.matches('\n').count() == 1 && !out.contains('\r'),
        "{out:?}"
    );
    let data = out
        .trim_end_matches('\n')
        .strip_prefix("::warning title=Claim table::")
        .unwrap();
    assert_eq!(
        runner_decoded(data),
        format!("the check could not run: {error}"),
        "{out:?}"
    );
    assert!(matches!(
        report(failed(), HEAD, true, &mut Vec::new()),
        Err(ClaimTableError::Command(_))
    ));
}

/// A PR body is untrusted input (a fork can write it), and `ci.yml` prints
/// the report. No line of it may start a workflow command, warn-only and
/// enforced alike. A finding can echo body text (a mutant script path
/// whole, an owed cell's phrase), so a bare `\r` there would let
/// `::add-mask::` or `::error` follow it (#3328 item 3), and a `%0A` would
/// decode into a new line of the warning's data.
#[test]
fn a_body_cannot_start_a_workflow_command_in_the_report() {
    // A bare `\r` in the mutant script path; a `\r` in an owed cell, whose
    // phrase the finding echoes; and a `%0A` the runner would decode in a
    // warning's data, changing what the annotation shows.
    for (body, echoed) in [
        (
            format!(
                "Mutant script: `scripts/x\r::add-mask::secret.sh`\n\n{TABLE}| 1 | c | `expose_restores_the_word` | `A1` | x86 | run 46221565793 |\n"
            ),
            "secret.sh",
        ),
        (
            row("c | `expose_restores_the_word` | `A1` | x86 | -\r::owed"),
            "owed",
        ),
        (
            format!(
                "Mutant script: `scripts/x%0A::add-mask::hidden.sh`\n\n{TABLE}| 1 | c | `expose_restores_the_word` | `A1` | x86 | run 46221565793 |\n"
            ),
            "hidden.sh",
        ),
    ] {
        let (tables, findings) = checked(&body);
        assert!(!findings.is_empty(), "{body:?}");
        for enforced in [false, true] {
            let mut out = Vec::new();
            let _ = report(
                Ok((tables.clone(), findings.clone())),
                HEAD,
                enforced,
                &mut out,
            );
            let out = String::from_utf8(out).unwrap();
            assert!(out.contains(echoed), "{out:?}");
            // Every printed line keeps the check's prefix, and no body byte
            // ends a line early.
            let printed: Vec<&str> = out.split('\n').collect();
            for line in &printed {
                assert!(
                    !line.contains('\r')
                        && (line.is_empty()
                            || line.starts_with("::warning title=Claim table::")
                            || line.starts_with("claim-table: ")),
                    "enforced {enforced}: line {line:?} in {out:?}"
                );
            }
            // Warn-only, each finding is one warning, in order, and its
            // data decoded as the runner decodes command data reads back as
            // the finding itself: the body can't change what it shows.
            if !enforced {
                // The findings, then the summary line and the final newline.
                assert_eq!(printed.len(), findings.len() + 2, "{out:?}");
                for (line, finding) in printed.iter().zip(&findings) {
                    let data = line
                        .strip_prefix("::warning title=Claim table::")
                        .unwrap_or_else(|| panic!("{line:?} is not a warning"));
                    assert_eq!(runner_decoded(data), finding.to_string(), "{out:?}");
                }
            }
        }
    }
}

/// Command data as the runner decodes it: `%25`, `%0D` and `%0A`, in one
/// pass.
fn runner_decoded(data: &str) -> String {
    let mut out = String::new();
    let mut rest = data;
    while let Some(at) = rest.find('%') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        let (decoded, used) = if tail.starts_with("%25") {
            ("%", 3)
        } else if tail.starts_with("%0D") {
            ("\r", 3)
        } else if tail.starts_with("%0A") {
            ("\n", 3)
        } else {
            ("%", 1)
        };
        out.push_str(decoded);
        rest = &tail[used..];
    }
    out.push_str(rest);
    out
}

/// A mutant script path is a plain repository path: anything outside
/// `[A-Za-z0-9_./-]` is refused before it is read or printed.
#[test]
fn a_mutant_script_path_is_plain() {
    for path in [
        "scripts/a b.sh",
        "scripts/a\tb.sh",
        "scripts/a%0Ab.sh",
        "scripts/a:b.sh",
    ] {
        let body = format!(
            "Mutant script: `{path}`\n\n{TABLE}| 1 | c | `expose_restores_the_word` | `A1` | x86 | run 46221565793 |\n"
        );
        assert_eq!(
            findings(&body),
            vec![
                Finding::MutantScriptBadPath { path: path.into() },
                Finding::MutantNotInScript {
                    line: 5,
                    id: "A1".into(),
                },
            ],
            "{path:?}"
        );
    }
}

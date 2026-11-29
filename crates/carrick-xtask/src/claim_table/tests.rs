use super::*;

const HEAD: &str = "1111111111111111111111111111111111111111";
const OTHER: &str = "2222222222222222222222222222222222222222";

/// A committed tree: one test source and one mutant script.
fn repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("crates/demo/src")).unwrap();
    std::fs::create_dir_all(root.join("scripts/mutants")).unwrap();
    std::fs::write(
        root.join("crates/demo/src/lib.rs"),
        "#[test]\nfn a_sibling_never_reaches_a_staged_leaf() {}\n#[test]\nfn expose_restores_the_word() {}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("scripts/mutants/3232.sh"),
        "#!/bin/sh\ncase \"$1\" in\n  A1) sed -i s/x/y/ f ;;\n  X2-live) sed -i s/y/z/ f ;;\nesac\n",
    )
    .unwrap();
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

fn runs() -> FileRunHeads {
    FileRunHeads(BTreeMap::from([
        (46221565793, HEAD.to_owned()),
        (46221563994, HEAD.to_owned()),
        (46208427285, OTHER.to_owned()),
    ]))
}

fn findings(body: &str) -> Vec<Finding> {
    let dir = repo();
    let tree = GitTree {
        root: dir.path(),
        rev: "HEAD",
    };
    check(body, HEAD, &tree, &runs()).unwrap().1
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
fn a_fixed_body_passes() {
    assert_eq!(findings(FIXED), Vec::<Finding>::new());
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
            Finding::NoWitness { line: 7 },
            Finding::NoMutantId { line: 7 },
        ]
    );
}

#[test]
fn a_body_with_no_claim_table_has_nothing_to_check() {
    let body = "| Step | Result |\n|---|---|\n| fmt | ok |\n";
    let dir = repo();
    let tree = GitTree {
        root: dir.path(),
        rev: "HEAD",
    };
    let (tables, found) = check(body, HEAD, &tree, &runs()).unwrap();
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
fn a_mutant_script_must_be_named_and_committed() {
    let row = "| # | Claim | Witness | Mutant | Lane | Evidence |\n|---|---|---|---|---|---|\n| 1 | c | `expose_restores_the_word` | `A1` | x86 | run 46221565793 |\n";
    assert_eq!(findings(row), vec![Finding::NoMutantScript]);
    let missing = format!("Mutant script: `scripts/mutants/9999.sh`\n\n{row}");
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
}

#[test]
fn an_unknown_run_and_an_empty_lane_are_findings() {
    let body = "\
Mutant script: `scripts/mutants/3232.sh`

| # | Claim | Witness | Mutant | Lane | Evidence |
|---|---|---|---|---|---|
| 1 | c | `expose_restores_the_word` | `A1` | — | https://github.com/carrick-sh/carrick/actions/runs/40000000001 |
";
    assert_eq!(
        findings(body),
        vec![
            Finding::EmptyCell {
                line: 5,
                column: Column::Lane,
            },
            Finding::RunUnknown {
                line: 5,
                run: 40000000001,
            },
        ]
    );
}

#[test]
fn a_witness_may_be_a_run_on_the_head() {
    let body = "\
Mutant script: `scripts/mutants/3232.sh`

| # | Claim | Witness | Mutant | Lane | Evidence |
|---|---|---|---|---|---|
| 1 | The dispatch interleaves | run 46221565793 `ab.tsv` | `A1` | hosted x86 | the `ab.tsv` round order |
";
    assert_eq!(findings(body), Vec::<Finding>::new());
}

#[test]
fn backticked_owed_names_and_pipes_stay_in_their_cell() {
    let body = "\
Mutant script: `scripts/mutants/3232.sh`

| # | Claim | Witness | Mutant | Lane | Evidence |
|---|---|---|---|---|---|
| 1 | `a | b` stays one cell | `expose_restores_the_word` | `A1` | `owed_retired_terminals` lane | run 46221565793 |
";
    assert_eq!(findings(body), Vec::<Finding>::new());
}

#[test]
fn cited_runs_reads_lists_links_and_base_runs() {
    let patterns = Patterns::new().unwrap();
    assert_eq!(
        patterns.cited_runs("runs 46221565793, 46221563994 and 46208427285; base run 46210122531"),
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
        ]
    );
    assert_eq!(patterns.cited_runs("run 3 of 20"), Vec::new());
}

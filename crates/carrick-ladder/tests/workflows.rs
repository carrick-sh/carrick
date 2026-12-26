//! Some workflows run the code of a commit that somebody names, and they are started on `main`. So such a run gets nothing that a
//! branch could misuse: no right to write, no secret, and no cache that a job of `main` reads later. GitHub would run one that
//! forgets this just as well, and nobody would notice.
#![cfg(not(target_os = "none"))]

use std::{fs, path::Path};

/// How such a workflow says which commit it's about.
const WHICH: [&str; 2] = ["${{ inputs.commit }}", "${{ inputs.commit || github.sha }}"];
const TYPED_IN: &str = "a shell reads what somebody has typed in";
const WRITES: &str = "it may do more than read";
const STRANGER: &str = "a pull request from anywhere starts it with the rights of main";
const A_NAME: &str = "it doesn't look first whether that's a whole commit";
const TITLE: &str = "the title doesn't end with the commit, where the scripts look for it";
const SECRET: &str = "a branch could read a secret";
const CACHE: &str = "a job of main could find in a cache what a branch has put there";
const CHECKOUT: &str = "it takes another commit, or leaves the token where the code finds it";

/// Each workflow with its name.
fn workflows() -> Vec<(String, String)> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows");
    let files = fs::read_dir(folder).expect("the workflows");
    let files = files.map(|file| file.expect("a file"));
    let named = files.map(|file| {
        let name = file.file_name().into_string().expect("UTF-8");
        (name, fs::read_to_string(file.path()).expect("text"))
    });
    named.collect()
}
/// What the shell gets: each `run:` with the lines that belong to it.
fn commands(workflow: &str) -> Vec<String> {
    let bare = |line: &str| line.trim_start_matches([' ', '-']).to_owned();
    let mut all: Vec<String> = Vec::new();
    let mut inside = None;
    for line in workflow.lines().filter(|line| !line.trim().is_empty()) {
        let depth = line.len() - bare(line).len();
        if bare(line).starts_with("run:") {
            inside = Some(depth);
            all.push(String::new())
        } else if inside.is_some_and(|its| depth <= its) {
            inside = None
        }
        if let (Some(_), Some(command)) = (inside, all.last_mut()) {
            command.push_str(line);
            command.push('\n')
        }
    }
    all
}
fn takes_a_commit(workflow: &str) -> bool {
    workflow.contains("\n    inputs:\n") && workflow.contains("\n      commit:\n")
}
/// What is wrong with any workflow. Nobody may start one that writes, and no shell may read what comes from outside.
fn wrong_with(workflow: &str) -> Vec<&'static str> {
    let typed = commands(workflow).iter().any(|one| one.contains("inputs."));
    let rights = workflow.contains("\npermissions:\n  contents: read\n");
    let writes = workflow.contains(": write") || workflow.contains("write-all");
    let stranger = ["pull_request_target", "workflow_run"].map(|on| workflow.contains(on));
    let all = [
        (typed, TYPED_IN),
        (!rights || writes, WRITES),
        (stranger.contains(&true), STRANGER),
    ];
    let wrong = all.into_iter().filter(|&(is_wrong, _)| is_wrong);
    wrong.map(|(_, why)| why).collect()
}
/// What else is wrong with one that runs a commit that somebody names.
fn wrong_with_a_commit(workflow: &str) -> Vec<&'static str> {
    let has = |what: &str| workflow.contains(what);
    let looks = "[[ \"$COMMIT\" =~ ^[0-9a-f]{40}$ ]] || {";
    let is_whole = commands(workflow)
        .first()
        .is_some_and(|one| one.contains(looks));
    let is_last = WHICH.iter().any(|which| {
        let mut title = workflow
            .lines()
            .filter(|line| line.starts_with("run-name:"));
        title.any(|line| line.ends_with(&format!(" {which}\"")))
    });
    let steps = workflow.split("\n      - ");
    let mut checkouts = steps.filter(|step| step.starts_with("uses: actions/checkout@"));
    let is_it = checkouts.next().is_some_and(|step| {
        let named = WHICH
            .iter()
            .any(|which| step.contains(&format!("\n          ref: {which}\n")));
        named && step.contains("\n          persist-credentials: false")
    });
    let all = [
        (!is_whole, A_NAME),
        (!is_last, TITLE),
        (has("secrets.") || has("github.token"), SECRET),
        (!has("\ncache-mode: none\n") || has("cache@"), CACHE),
        (!is_it || checkouts.next().is_some(), CHECKOUT),
    ];
    let wrong = all.into_iter().filter(|&(is_wrong, _)| is_wrong);
    wrong.map(|(_, why)| why).collect()
}

#[test]
fn no_workflow_gives_a_branch_what_it_could_misuse() {
    let all = workflows();
    let mut named = 0;
    for (name, text) in &all {
        assert_eq!(wrong_with(text), [""; 0], "{name}");
        if takes_a_commit(text) {
            named += 1;
            assert_eq!(wrong_with_a_commit(text), [""; 0], "{name}")
        }
    }
    assert!(named > 0, "none of them takes a commit: {all:?}")
}

/// Each of these is one careless change of a workflow that is there.
#[test]
fn a_careless_change_is_noticed() {
    let all = workflows();
    let its = all.iter().find(|(name, _)| name == "ask-linux.yml");
    let (_, good) = its.expect("ask-linux.yml");
    for (from, to, why) in [
        (
            "--here \"$PROGRAMS\"",
            "--here ${{ inputs.programs }}",
            TYPED_IN,
        ),
        ("  contents: read\n", "  contents: write\n", WRITES),
        ("permissions:\n  contents: read\n", "", WRITES),
        (
            "contents: read\n",
            "contents: read\n  actions: write\n",
            WRITES,
        ),
        ("  workflow_dispatch:", "  pull_request_target:", STRANGER),
        ("^[0-9a-f]{40}$", "^[0-9a-f]+$", A_NAME),
        (
            " at ${{ inputs.commit }}\"",
            " at ${{ inputs.commit }} now\"",
            TITLE,
        ),
        (
            "          PROGRAMS: ",
            "          KEY: ${{ secrets.KEY }}\n          PROGRAMS: ",
            SECRET,
        ),
        ("\ncache-mode: none\n", "\n", CACHE),
        (
            "      - run: rustup",
            "      - uses: actions/cache@v5\n      - run: rustup",
            CACHE,
        ),
        ("ref: ${{ inputs.commit }}", "ref: main", CHECKOUT),
        (
            "persist-credentials: false",
            "persist-credentials: true",
            CHECKOUT,
        ),
        (
            "      - run: rustup",
            "      - uses: actions/checkout@v7\n      - run: rustup",
            CHECKOUT,
        ),
    ] {
        let bad = good.replacen(from, to, 1);
        assert_ne!(&bad, good, "{from} isn't there");
        let wrong = [wrong_with(&bad), wrong_with_a_commit(&bad)].concat();
        assert_eq!(wrong, [why], "{from} -> {to}")
    }
}

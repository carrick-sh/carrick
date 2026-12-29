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
/// What a shell gets, or an action that runs a script: each `run:` and `script:` with the lines that belong to it.
fn commands(workflow: &str) -> Vec<String> {
    let bare = |line: &str| line.trim_start_matches([' ', '-']).to_owned();
    let mut all: Vec<String> = Vec::new();
    let mut inside = None;
    for line in workflow.lines().filter(|line| !line.trim().is_empty()) {
        let depth = line.len() - bare(line).len();
        if ["run:", "script:"]
            .iter()
            .any(|it| bare(line).starts_with(it))
        {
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
/// Whatever stands in one of the expressions `${{ }}` of this text.
fn expressions(text: &str) -> Vec<&str> {
    let begun = text.split("${{").skip(1);
    begun
        .filter_map(|it| Some(it.split_once("}}")?.0))
        .collect()
}
/// Can somebody say what it runs? Whatever the input is called, it has one then, or a checkout that takes something else than usual.
fn may_run_a_branch(workflow: &str) -> bool {
    workflow.contains(" inputs:") || workflow.contains(" ref: ")
}
/// What is wrong with a workflow. Nobody may start one that writes, and no shell may read what somebody has typed in.
fn wrong_with(workflow: &str) -> Vec<&'static str> {
    let commands = commands(workflow);
    let mut read = commands.iter().flat_map(|one| expressions(one));
    let typed = read.any(|one| one.contains("inputs"));
    let rights = workflow.contains("\npermissions:\n  contents: read\n");
    let writes = workflow.contains(": write") || workflow.contains("write-all");
    let stranger = ["pull_request_target", "workflow_run", "issue_comment"];
    let stranger = stranger.map(|on| workflow.contains(on));
    let all = [
        (typed, TYPED_IN),
        (!rights || writes, WRITES),
        (stranger.contains(&true), STRANGER),
    ];
    let wrong = all.into_iter().filter(|&(is_wrong, _)| is_wrong);
    let mut wrong: Vec<_> = wrong.map(|(_, why)| why).collect();
    if may_run_a_branch(workflow) {
        wrong.extend(wrong_with_a_commit(workflow))
    }
    wrong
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
    // There is one checkout, whatever its step is called.
    let steps = workflow.split("\n      - ");
    let mut checkouts = steps.filter(|step| step.contains("actions/checkout@"));
    let is_it = checkouts.next().is_some_and(|step| {
        let named = WHICH
            .iter()
            .any(|which| step.contains(&format!("\n          ref: {which}\n")));
        named && step.contains("\n          persist-credentials: false")
    });
    let is_secret = |one: &&str| one.contains("secrets") || one.contains("token");
    let mut lines = workflow.lines().map(str::trim_start);
    let secret = expressions(workflow).iter().any(is_secret)
        || lines.any(|line| line.starts_with("secrets:"));
    let all = [
        (!is_whole, A_NAME),
        (!is_last, TITLE),
        (secret, SECRET),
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
        named += u32::from(may_run_a_branch(text))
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
        (
            "--here \"$PROGRAMS\"",
            "--here ${{ inputs['programs'] }}",
            TYPED_IN,
        ),
        (
            "      - run: rustup",
            "      - uses: actions/github-script@v8\n        with:\n          script: ask(${{ inputs.programs }})\n      - run: rustup",
            TYPED_IN,
        ),
        (
            "  workflow_dispatch:",
            "  issue_comment:\n  workflow_dispatch:",
            STRANGER,
        ),
        (
            "          PROGRAMS: ",
            "          ALL: ${{ toJSON(secrets) }}\n          PROGRAMS: ",
            SECRET,
        ),
        (
            "    strategy:\n",
            "    secrets: inherit\n    strategy:\n",
            SECRET,
        ),
        (
            "          PROGRAMS: ",
            "          KEY: ${{ github['token'] }}\n          PROGRAMS: ",
            SECRET,
        ),
        (
            "      - run: rustup",
            "      - name: Tools\n        uses: actions/checkout@v7\n      - run: rustup",
            CHECKOUT,
        ),
    ] {
        let bad = good.replacen(from, to, 1);
        assert_ne!(&bad, good, "{from} isn't there");
        assert_eq!(wrong_with(&bad), [why], "{from} -> {to}")
    }
    // However somebody writes the input, it's still a workflow of this kind.
    let one_line = "      commit: {required: true, type: string}\n";
    let whole = "      commit:\n        description: The commit that has these programs, with all its 40 digits\n        required: true\n        type: string\n";
    for (from, to) in [
        ("      commit:\n", "      sha:\n"),
        ("      commit:\n", "      commit: # with all its digits\n"),
        ("    inputs:\n", "    inputs: # what to try\n"),
        (whole, one_line),
    ] {
        let other = good.replacen(from, to, 1);
        assert_ne!(&other, good, "{from} isn't there");
        assert_eq!(wrong_with(&other), [""; 0], "{to}");
        let bad = other.replacen("\ncache-mode: none\n", "\n", 1);
        assert_eq!(wrong_with(&bad), [CACHE], "nobody looks at it: {to}")
    }
}

/// They are ignored everywhere else, so a new one that isn't there would never run.
#[test]
fn one_script_runs_whatever_needs_an_official_image() {
    let ladder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = fs::read_to_string(ladder.join("../../scripts/official-images.sh"));
    let script = script.expect("the script");
    let calls = script.lines().map(str::trim_start);
    let calls = calls.filter(|line| line.starts_with("its "));
    // A test's modules stand before its name there.
    let named: Vec<_> = calls
        .flat_map(str::split_whitespace)
        .filter_map(|word| word.rsplit("::").next())
        .collect();
    // In two pieces, or this file would have one too.
    let ignored = ["#[ignore = \"it may ask a ", "registry on the internet\"]"].concat();
    let mut there = Vec::new();
    let mut folders = vec![ladder.join("tests")];
    while let Some(folder) = folders.pop() {
        for file in fs::read_dir(folder).expect("a folder of ours") {
            let path = file.expect("a file").path();
            if path.is_dir() {
                folders.push(path)
            } else if path.extension().is_some_and(|its| its == "rs") {
                let text = fs::read_to_string(path).expect("text");
                for behind in text.split(&ignored).skip(1) {
                    let name = behind
                        .split_once("fn ")
                        .and_then(|(_, its)| its.split_once('('));
                    there.push(name.expect("a test").0.to_owned())
                }
            }
        }
    }
    assert!(!there.is_empty(), "the tests give another reason now");
    there.retain(|name| !named.contains(&name.as_str()));
    assert_eq!(
        there, [""; 0],
        "scripts/official-images.sh doesn't run these"
    );
}

/// Checks workflow lines outside block scalars (`|` / `>`) for unquoted plain-value syntax traps:
/// leading tab, a plain value beginning with `! & * % @ \` | > ] } ,`, or containing `": "` / ending
/// with `':'`. This does not check full YAML validity (indentation, open quotes, or open brackets).
fn plain_value_traps(workflow: &str) -> Vec<String> {
    let mut bad = Vec::new();
    let mut block: Option<usize> = None;
    for (idx, line) in workflow.lines().enumerate() {
        let no = idx + 1;
        if line.starts_with('\t') {
            bad.push(format!("line {no}: leading tab"));
            continue;
        }
        let trimmed = line.trim_start_matches(' ');
        let indent = line.len() - trimmed.len();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if block.is_some_and(|b| indent > b) {
            continue;
        }
        block = None;
        let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        let value = match body.split_once(": ") {
            Some((_, v)) => v.trim_start(),
            None if body.ends_with(':') => continue,
            None => body,
        };
        let value = value.split(" #").next().unwrap_or(value).trim_end();
        if value.is_empty() || value.starts_with(['\'', '"', '[', '{', '#']) {
            continue;
        }
        if value.starts_with(['|', '>'])
            && value[1..]
                .bytes()
                .all(|b| matches!(b, b'-' | b'+' | b'1'..=b'9'))
        {
            block = Some(indent);
            continue;
        }
        if value.starts_with(['!', '&', '*', '%', '@', '`', '|', '>', ']', '}', ',']) {
            bad.push(format!(
                "line {no}: plain value starts with special char: {value}"
            ));
        } else if value.contains(": ") || value.ends_with(':') {
            bad.push(format!(
                "line {no}: plain value contains unquoted colon: {value}"
            ));
        }
    }
    bad
}

#[test]
fn workflow_values_avoid_plain_traps() {
    for (name, text) in workflows() {
        let traps = plain_value_traps(&text);
        assert!(traps.is_empty(), "{name}: {}", traps.join("; "));
    }
    assert!(!plain_value_traps("jobs:\n  m:\n    if: !cancelled() && true\n").is_empty());
    assert!(!plain_value_traps("jobs:\n  m:\n    name: *alias\n").is_empty());
    assert!(!plain_value_traps("jobs:\n  m:\n    name: a: b\n").is_empty());
    assert!(!plain_value_traps("\tjobs:\n").is_empty());
    assert!(
        plain_value_traps(
            "jobs:\n  m:\n    if: needs.what.outputs.code == 'true' && !cancelled()\n    run: |\n      !ok: fine\n"
        )
        .is_empty()
    );
}

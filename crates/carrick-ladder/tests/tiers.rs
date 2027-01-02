//! Which checks a push gets: `scripts/tier.sh` says it, and `scripts/quick.list` has what never needs all of them. If the script were wrong,
//! a change of a lock would come into a batch with the quick checks alone, and every line on GitHub would be green.
//!
//! No mistake: a script and a list decide, and nothing can be planted there. So each rule has a wrong list or a wrong word here.
#![cfg(unix)]
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const LIST: &str = "\
# A comment, and an empty line

docs/
crates/a/src/quick.rs
crates/a/tests/
not crates/a/tests/check.rs
";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
/// A folder with our script, with this list, and with the files that `LIST` names. Each test needs a name of its own for it.
fn folder(name: &str, list: &str) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    for inside in ["scripts", "docs", "crates/a/src", "crates/a/tests/check"] {
        fs::create_dir_all(folder.join(inside)).expect("our own directory");
    }
    let script = "scripts/tier.sh";
    fs::copy(root().join(script), folder.join(script)).expect("the script");
    fs::write(folder.join("scripts/quick.list"), list).expect("our own directory");
    for file in ["crates/a/src/quick.rs", "crates/a/tests/check.rs"] {
        fs::write(folder.join(file), "").expect("our own directory");
    }
    folder
}
/// What the script says to a change of these files, or `None` if it refuses.
fn says(folder: &Path, branch_and_draft: [&str; 2], files: &str) -> Option<String> {
    let mut sh = Command::new("sh");
    sh.arg(folder.join("scripts/tier.sh"))
        .args(branch_and_draft)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut sh = sh.spawn().expect("sh");
    let mut input = sh.stdin.take().expect("a pipe");
    // It may refuse before it has read them.
    let _ = input.write_all(files.as_bytes());
    drop(input);
    let out = sh.wait_with_output().expect("it ends");
    let said = String::from_utf8(out.stdout).expect("text");
    out.status.success().then_some(said)
}

const TEXT: &str = "code=false\nfull=false\nlater=false\nrecords=false\nbatch=false\n";
const QUICK: &str = "code=true\nfull=false\nlater=false\nrecords=false\nbatch=false\n";
const QUICK_RECORDS: &str = "code=true\nfull=false\nlater=false\nrecords=true\nbatch=false\n";
/// Quick for now. The full set has to follow.
const LATER: &str = "code=true\nfull=false\nlater=true\nrecords=false\nbatch=false\n";
const LATER_RECORDS: &str = "code=true\nfull=false\nlater=true\nrecords=true\nbatch=false\n";
const FULL: &str = "code=true\nfull=true\nlater=false\nrecords=false\nbatch=false\n";
const FULL_RECORDS: &str = "code=true\nfull=true\nlater=false\nrecords=true\nbatch=false\n";
const BATCH_FULL: &str = "code=true\nfull=true\nlater=false\nrecords=false\nbatch=true\n";
const DRAFT: [&str; 2] = ["work/one", "true"];
const READY: [&str; 2] = ["work/one", "false"];
const BATCH: [&str; 2] = ["batch/one", "true"];

#[test]
fn each_change_has_its_tier() {
    let ours = folder("tiers-each", LIST);
    let quick = "crates/a/src/quick.rs\n";
    let sensitive = "crates/a/src/lock.rs\n";
    for (files, draft, ready, batch) in [
        ("docs/a.md\nAGENTS.md\n", TEXT, TEXT, TEXT),
        (quick, QUICK, QUICK, BATCH_FULL),
        (
            "docs/a.png\ncrates/a/src/quick/part.rs\n",
            QUICK,
            QUICK,
            BATCH_FULL,
        ),
        (sensitive, LATER, FULL, BATCH_FULL),
        // One file is enough, wherever it stands, and also with what it was called before.
        (
            "crates/a/src/quick.rs\ncrates/a/src/lock.rs\ndocs/a.md\n",
            LATER,
            FULL,
            BATCH_FULL,
        ),
        (
            "crates/a/src/quick.rs\tcrates/a/src/lock.rs\n",
            LATER,
            FULL,
            BATCH_FULL,
        ),
        // Nobody has thought about these. The last two only begin like one that is there.
        ("crates/new/src/lib.rs\n", LATER, FULL, BATCH_FULL),
        ("a new file.md\n", LATER, FULL, BATCH_FULL),
        ("crates/a/src/quick.rs.new\n", LATER, FULL, BATCH_FULL),
        ("crates/a/src/quicker.rs\n", LATER, FULL, BATCH_FULL),
        // Text is never sensitive, whether anybody knows it or not.
        ("NEW.md\n", TEXT, TEXT, TEXT),
        (
            "NEW.md\ndocs/new.md\ncrates/a/src/quick.rs\n",
            QUICK,
            QUICK,
            BATCH_FULL,
        ),
        ("crates/a/tests/new.rs\n", QUICK, QUICK, BATCH_FULL),
        ("crates/a/tests/check.rs\n", LATER, FULL, BATCH_FULL),
        ("crates/a/tests/check/more.rs\n", LATER, FULL, BATCH_FULL),
        // A commit that changes nothing: cannot tell what changed, so check records too (except in a batch).
        ("", LATER_RECORDS, FULL_RECORDS, BATCH_FULL),
    ] {
        for (of, want) in [(DRAFT, draft), (READY, ready), (BATCH, batch)] {
            assert_eq!(
                says(&ours, of, files).as_deref(),
                Some(want),
                "{of:?}: {files:?}"
            )
        }
    }
    // Only the beginning of the name makes a batch.
    let near = ["work/batch/one", "true"];
    assert_eq!(says(&ours, near, quick).as_deref(), Some(QUICK));
}

#[test]
fn what_nobody_understands_is_an_error() {
    let file = "docs/a.md\n";
    let good = folder("tiers-good", LIST);
    assert_eq!(says(&good, READY, file).as_deref(), Some(TEXT));
    for of in [["", "true"], ["work/one", ""], ["work/one", "null"]] {
        assert_eq!(says(&good, of, file), None, "{of:?}")
    }
    for (name, list) in [
        ("tiers-gone", "docs/\ncrates/a/src/gone.rs\n"),
        ("tiers-no-folder", "docs/\ncrates/b/\n"),
        ("tiers-a-file-as-folder", "docs/\ncrates/a/src/quick.rs/\n"),
        // Without its `/` it would mean only the folder itself, and no file in it.
        ("tiers-a-folder-as-file", "docs\n"),
        ("tiers-not-gone", "docs/\nnot crates/a/tests/gone.rs\n"),
        // The later line would win, whichever is meant.
        (
            "tiers-not-and-yes",
            "docs/\nnot crates/a/src/quick.rs\ncrates/a/src/quick.rs\n",
        ),
        ("tiers-twice", "docs/\ndocs/\n"),
        (
            "tiers-a-file-and-its-folder",
            "not crates/a/tests/check.rs\ncrates/a/tests/check/\n",
        ),
        ("tiers-empty", "# nothing\n"),
        ("tiers-only-not", "not docs/\n"),
    ] {
        let bad = folder(name, list);
        assert_eq!(says(&bad, READY, file), None, "{list:?}");
        assert_eq!(says(&bad, BATCH, file), None, "{list:?}, also in a batch");
    }
}

/// The lines of our list that count.
fn ours() -> Vec<String> {
    let list = fs::read_to_string(root().join("scripts/quick.list")).expect("our list");
    let lines = list.lines().filter(|line| !line.is_empty());
    let lines = lines.filter(|line| !line.starts_with('#') && !line.starts_with("not "));
    lines.map(str::to_owned).collect()
}
/// Our own list and script, with what the owner has named: locks, memory, signals, CPUs and the checks (2026-12-27).
#[test]
fn our_own_list_leaves_out_what_is_sensitive() {
    let to = |file: &str| {
        assert!(
            root().join(file).exists(),
            "{file} has gone: name what has its place"
        );
        says(&root(), READY, &format!("{file}\n"))
    };
    for file in [
        "crates/carrick-sync/src/lib.rs",
        "crates/carrick-arch/src/lib.rs",
        "crates/carrick-mem/src/lib.rs",
        "crates/carrick-cpu-arm64/src/lib.rs",
        "crates/carrick-cpu-x86/src/lib.rs",
        "crates/carrick-hvf/src/lib.rs",
        "crates/carrick-kvm/src/lib.rs",
        "crates/carrick-soft/src/lib.rs",
        "crates/carrick-soft-arm64/src/lib.rs",
        "crates/carrick-soft-x86/src/lib.rs",
        "crates/carrick-wire/src/ring.rs",
        "crates/carrick-machine/src/kick.rs",
        "crates/carrick-kernel/src/sched.rs",
        "crates/carrick-kernel/src/fork.rs",
        "crates/carrick-kernel/src/thread.rs",
        "crates/carrick-kernel/src/process.rs",
        "crates/carrick-kernel/src/stream.rs",
        "crates/carrick-kernel/src/time.rs",
        "crates/carrick-kernel/src/idle.rs",
        "crates/carrick-guest-linux/src/futex.rs",
        "crates/carrick-guest-linux/src/signal.rs",
        "crates/carrick-guest-linux/src/memory.rs",
        "crates/carrick-guest-linux/src/farewell.rs",
        "crates/carrick-guest-linux/src/exec.rs",
        "crates/carrick-guest-linux/src/rseq.rs",
        "crates/carrick-guest-linux/src/turns.rs",
        "crates/carrick-ladder/src/plant.rs",
        "crates/carrick-ladder/src/reach.rs",
        "crates/carrick-ladder/src/bin/mistakes.rs",
        "crates/carrick-guest-linux/src/about.rs",
        "crates/carrick-guest-linux/src/args.rs",
        "crates/carrick-guest-linux/src/files.rs",
        "crates/carrick-guest-linux/src/paths.rs",
        "crates/carrick-guest-linux/src/prctl.rs",
        // Models of who waits for whom, which are tests here.
        "crates/carrick-guest-linux/tests/model/family.rs",
        "crates/carrick-guest-linux/tests/model/groups.rs",
        "crates/carrick-guest-linux/tests/model/main.rs",
        "crates/carrick-guest-linux/tests/model/names.rs",
        "crates/carrick-ladder/tests/limits.rs",
        "crates/carrick-ladder/tests/plant.rs",
        "crates/carrick-ladder/tests/tiers.rs",
        "crates/carrick-ladder/tests/workflows.rs",
        ".github/workflows/checks.yml",
        "scripts/quick.list",
        "scripts/tier.sh",
        "scripts/limits.sh",
        "Cargo.lock",
        "rust-toolchain.toml",
    ] {
        let want = if file.starts_with("crates/carrick-ladder/") {
            FULL_RECORDS
        } else {
            FULL
        };
        assert_eq!(to(file).as_deref(), Some(want), "{file}")
    }
    // And something is quick, or there would be no tiers.
    let quick = "crates/carrick-guest-linux/src/attributes.rs";
    assert_eq!(to(quick).as_deref(), Some(QUICK));
}

/// All Rust files that a line of the list stands for.
fn files_of(line: &str) -> Vec<PathBuf> {
    let place = root().join(line);
    let mut folders = vec![place.with_extension("")];
    let mut files = Vec::new();
    if place.is_file() {
        files.push(place)
    }
    while let Some(folder) = folders.pop().filter(|it| it.is_dir()) {
        for it in fs::read_dir(folder).expect("our folder") {
            let path = it.expect("a file").path();
            match path.is_dir() {
                true => folders.insert(0, path),
                false => files.push(path),
            }
        }
    }
    files.retain(|file| file.extension().is_some_and(|it| it == "rs"));
    files
}
/// What says that code has to do with other CPUs, with memory or with signals. Whoever holds one of our locks names `carrick_sync`, or
/// calls something that takes one or waits.
const SENSITIVE: [&str; 20] = [
    "unsafe",
    "asm!",
    "global_asm!",
    "carrick_sync",
    "Mutex",
    "RwMutex",
    "RwLock",
    "Condvar",
    "SpinLock",
    "RwWord",
    "Locked",
    "Gate",
    // A program's memory.
    "Space",
    "Transfer",
    "Racy",
    // A wait that a signal ends, and what a signal finds.
    "waits",
    "wait_any",
    "wait_until_fatal",
    "breathe",
    "signals",
];
/// The first line of code that has one of them.
fn is_sensitive(code: &str) -> Option<&str> {
    let has = |line: &str| {
        // What stands between quotes is no code.
        let code: Vec<_> = line.split('"').step_by(2).collect();
        let code = code.join(" ");
        let mut words = code.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '!');
        // `Space::change`, and what the kernel lends of its lists.
        [".change(", ".lend(", ".with(", ".wait("]
            .iter()
            .any(|it| code.contains(it))
            || words.any(|word| SENSITIVE.contains(&word) || word.starts_with("Atomic"))
    };
    let mut lines = code.lines().map(str::trim);
    lines.find(|line| !line.starts_with("//") && has(line))
}
/// Whether it reads our scripts or workflows, or runs what plants mistakes. Then it's a test of the checks.
fn is_of_the_checks(code: &str) -> bool {
    let lines = code.lines().map(str::trim);
    let mut lines = lines.filter(|line| !line.starts_with("//"));
    lines.any(|line| {
        [
            "scripts/",
            "scripts\"",
            ".github",
            "carrick_ladder::plant",
            // In a list of what is used, or behind such a list.
            "plant::",
        ]
        .iter()
        .any(|it| line.contains(it))
    })
}
/// Which files this line of the list may not stand for, each with the reason.
fn refused(line: &str) -> Vec<String> {
    let mut wrong = Vec::new();
    for file in files_of(line) {
        let code = fs::read_to_string(&file).expect("text");
        let name = file.strip_prefix(root()).expect("a file of ours");
        let name = name.to_str().expect("UTF-8");
        let is_a_test = name.contains("/tests/");
        if is_a_test && is_of_the_checks(&code) {
            wrong.push(format!("{name}: a test of the checks"))
        }
        // The ladder's programs and tests may do anything: they are what looks at the others.
        if !is_a_test
            && !name.starts_with("crates/carrick-ladder/")
            && let Some(line) = is_sensitive(&code)
        {
            wrong.push(format!("{name}: {line}"))
        }
    }
    wrong
}
/// A file is quick today, and somebody puts a lock into it. Then its line has to go.
#[test]
fn what_is_quick_has_nothing_sensitive() {
    let harmless = "// a Mutex\n#![forbid(unsafe_code)]\nsays \"it waits\"\n";
    assert_eq!(is_sensitive(harmless), None);
    for word in SENSITIVE {
        let code = format!("a({word}, 1)");
        assert_eq!(
            is_sensitive(&format!("fn a() {{}}\n  {code}")),
            Some(&code[..])
        )
    }
    for code in [
        "AtomicU32::new(0)",
        "cx.space.change(at, me)",
        "free(&mut cx.at.lend())",
        "self.list.with(at, me)",
        "self.news.wait(now)",
    ] {
        assert_eq!(is_sensitive(&format!("fn a() {{}}\n  {code}")), Some(code))
    }
    let is_quick = |line: &str| {
        let file = line.split(':').next().expect("a name");
        says(&root(), READY, &format!("{file}\n")).as_deref() == Some(QUICK)
    };
    let ours = ours();
    assert!(ours.iter().any(|line| !files_of(line).is_empty()));
    let mut wrong: Vec<_> = ours.iter().flat_map(|line| refused(line)).collect();
    // A line with `not` has taken care of the others.
    wrong.retain(|line| is_quick(line));
    assert_eq!(wrong, [""; 0], "these are no longer quick");
}
/// The same rule finds each of these. If one were on the list, the test above would name it.
#[test]
fn a_wrong_line_is_noticed() {
    for (line, why) in [
        // Our own locks, by the crate that has them.
        ("crates/carrick-guest-linux/src/about.rs", "carrick_sync"),
        ("crates/carrick-guest-linux/src/files.rs", "waits"),
        ("crates/carrick-guest-linux/src/paths.rs", "carrick_sync"),
        ("crates/carrick-guest-linux/src/prctl.rs", "carrick_sync"),
        ("crates/carrick-guest-linux/src/args.rs", "Space"),
        // It asks the list of free frames.
        ("crates/carrick-guest-linux/src/machine.rs", ".lend("),
        (
            "crates/carrick-guest-linux/src/descriptors.rs",
            "carrick_sync",
        ),
        ("crates/carrick-kernel/src/sched.rs", "Space"),
        (
            "crates/carrick-ladder/tests/embedder.rs",
            "a test of the checks",
        ),
        (
            "crates/carrick-ladder/tests/fake_cpu.rs",
            "a test of the checks",
        ),
        (
            "crates/carrick-ladder/tests/limits.rs",
            "a test of the checks",
        ),
        (
            "crates/carrick-ladder/tests/plant.rs",
            "a test of the checks",
        ),
        (
            "crates/carrick-ladder/tests/tiers.rs",
            "a test of the checks",
        ),
        (
            "crates/carrick-ladder/tests/workflows.rs",
            "a test of the checks",
        ),
    ] {
        let said = refused(line);
        assert!(
            said.iter()
                .any(|it| it.starts_with(line) && it.contains(why)),
            "{line} passes ({why}): {said:?}"
        );
    }
}

/// The workflow asks the script, and every job is of a kind that `scripts/limits.sh` knows. With any other `if` it would take a job that
/// was left out for one that has failed, or the other way round.
#[test]
fn the_workflow_does_what_the_script_says() {
    let workflow = fs::read_to_string(root().join(".github/workflows/checks.yml"));
    let workflow = workflow.expect("our workflow");
    for line in [
        "scripts/tier.sh \"$BRANCH\" \"$draft\" < \"$RUNNER_TEMP/files\" | tee -a \"$GITHUB_OUTPUT\"",
        "BRANCH: ${{ github.head_ref }}",
        "code: ${{ steps.tier.outputs.code }}",
        "full: ${{ steps.tier.outputs.full }}",
        "later: ${{ steps.tier.outputs.later }}",
        "batch: ${{ steps.tier.outputs.batch }}",
    ] {
        let has = workflow.lines().any(|its| its.trim() == line);
        assert!(has, "checks.yml lacks `{line}`")
    }
    let (_, jobs) = workflow.split_once("\njobs:\n").expect("its jobs");
    let mut of = String::new();
    let mut kinds: Vec<(String, &str)> = Vec::new();
    for line in jobs.lines() {
        if let Some(name) = line.strip_prefix("  ").and_then(|it| it.strip_suffix(':'))
            && !name.starts_with([' ', '#'])
        {
            of = name.to_owned()
        }
        if let Some(when) = line.strip_prefix("    if: ") {
            kinds.push((of.clone(), when))
        }
    }
    let with = |when: &str| -> Vec<&str> {
        let its = kinds.iter().filter(|(_, its)| *its == when);
        its.map(|(job, _)| &job[..]).collect()
    };
    let text = with("needs.what.outputs.code == 'false'");
    let quick = with("needs.what.outputs.code == 'true'");
    let mistakes_with_pack = with(
        "needs.what.outputs.code == 'true' && !cancelled() && (needs.what.outputs.full != 'true' || needs.mistakes-build.result == 'success')",
    );
    let full = with("needs.what.outputs.full == 'true'");
    let batch = with("needs.what.outputs.batch == 'true'");
    let last = with("always() && needs.what.outputs.code != 'false'");
    assert_eq!(text, ["documents"]);
    assert_eq!(
        quick,
        ["lint", "checks", "native-arm64", "guest-arm64", "records"]
    );
    assert_eq!(mistakes_with_pack, ["mistakes"]);
    assert_eq!(
        full,
        [
            "sync",
            "mistakes-build",
            "miri",
            "mistakes-arm64",
            "soft-arm64",
            "only-builds-arm64",
            "slices",
            "ships"
        ]
    );
    assert_eq!(batch, ["official-images"]);
    assert_eq!(last, ["limits"]);
    let known =
        text.len() + quick.len() + mistakes_with_pack.len() + full.len() + batch.len() + last.len();
    assert_eq!(known, kinds.len(), "an `if` that nobody knows: {kinds:?}");
    let (_, official) = jobs
        .split_once("\n  official-images:\n")
        .expect("official-images job in checks.yml");
    let official = official.split("\n  limits:\n").next().unwrap_or(official);
    assert!(
        official.contains("    timeout-minutes: 30\n"),
        "official-images in checks.yml must have timeout-minutes: 30"
    );
    assert!(
        official.contains("      - run: scripts/official-images.sh\n"),
        "official-images in checks.yml must run scripts/official-images.sh"
    );
    let steps = workflow
        .lines()
        .filter(|line| line.starts_with("      - if: needs."));
    assert_eq!(steps.count(), 0, "another step that a quick run leaves out");
    carrick_ladder::plant::check_pack_wiring(&workflow).expect("checks.yml pack wiring");
    carrick_ladder::ready::check_records_wiring(&workflow).expect("checks.yml records wiring");
}

#[test]
fn workflow_pack_lines_are_checked() {
    use carrick_ladder::plant::check_pack_wiring;
    let good = "\njobs:\n  mistakes-build:\n    strategy:\n      matrix:\n        part: [core, ladder]\n    steps:\n      - run: scripts/mistakes.sh\n        env:\n          CARRICK_MISTAKES_PREBUILT_WRITE: target/planted/manifest-${{ matrix.part }}.json\n          CARRICK_MISTAKES_PREBUILT_SCOPE: ${{ matrix.part }}\n  mistakes:\n    steps:\n      - run: scripts/mistakes.sh ${{ matrix.part }} --since HEAD^1\n        env:\n          CARRICK_MISTAKES_PREBUILT_READ: ${{ needs.what.outputs.full == 'true' && 'target/planted/manifest-core.json,target/planted/manifest-ladder.json' || '' }}\n";
    assert!(check_pack_wiring(good).is_ok());

    let no_matrix = good.replace("part: [core, ladder]", "part: [core]");
    check_pack_wiring(&no_matrix)
        .expect_err("workflow without pack wiring must be refused (single-part matrix)");

    let list_only = good.replace(
        "- run: scripts/mistakes.sh\n",
        "- run: scripts/mistakes.sh list\n",
    );
    check_pack_wiring(&list_only).expect_err("workflow without pack wiring must be refused");

    let shard_list_only = good.replace(
        "- run: scripts/mistakes.sh ${{ matrix.part }} --since HEAD^1\n",
        "- run: scripts/mistakes.sh list\n",
    );
    check_pack_wiring(&shard_list_only).expect_err("workflow without pack wiring must be refused");

    let no_read = good.replace(
        "CARRICK_MISTAKES_PREBUILT_READ: ${{ needs.what.outputs.full == 'true' && 'target/planted/manifest-core.json,target/planted/manifest-ladder.json' || '' }}",
        "OTHER: 1",
    );
    check_pack_wiring(&no_read).expect_err("workflow without pack wiring must be refused");

    let swapped = good.replace(
        "CARRICK_MISTAKES_PREBUILT_READ:",
        "CARRICK_MISTAKES_PREBUILT_WRITE:",
    );
    check_pack_wiring(&swapped).expect_err("workflow without pack wiring must be refused");
}

#[test]
fn a_pull_request_without_a_ladder_file_does_not_check_records() {
    let list = format!("{LIST}crates/carrick-ladder/programs/\n");
    let ours = folder("tiers-records-filter", &list);
    fs::create_dir_all(ours.join("crates/carrick-ladder/programs")).expect("our own directory");

    let non_ladder = "crates/a/src/quick.rs\n";
    let ladder = "crates/carrick-ladder/programs/hello.rs\n";
    let renamed_from_ladder = "crates/carrick-ladder/programs/old.rs\tcrates/a/src/quick.rs\n";
    let renamed_to_ladder = "crates/a/src/quick.rs\tcrates/carrick-ladder/programs/new.rs\n";

    // Without a ladder file, records=false so `what` does not install rustup or build anything.
    assert_eq!(says(&ours, DRAFT, non_ladder).as_deref(), Some(QUICK));
    assert_eq!(says(&ours, READY, non_ladder).as_deref(), Some(QUICK));
    assert_eq!(says(&ours, BATCH, non_ladder).as_deref(), Some(BATCH_FULL));

    // With a ladder file (or rename touching crates/carrick-ladder/), records=true except on a batch.
    for files in [ladder, renamed_from_ladder, renamed_to_ladder] {
        assert_eq!(
            says(&ours, DRAFT, files).as_deref(),
            Some(QUICK_RECORDS),
            "draft: {files:?}"
        );
        assert_eq!(
            says(&ours, READY, files).as_deref(),
            Some(QUICK_RECORDS),
            "ready: {files:?}"
        );
        assert_eq!(
            says(&ours, BATCH, files).as_deref(),
            Some(BATCH_FULL),
            "batch: {files:?}"
        );
    }

    // An empty (unreadable) file list checks records on non-batch PRs, never guesses.
    assert_eq!(says(&ours, DRAFT, "").as_deref(), Some(LATER_RECORDS));
    assert_eq!(says(&ours, READY, "").as_deref(), Some(FULL_RECORDS));
    assert_eq!(says(&ours, BATCH, "").as_deref(), Some(BATCH_FULL));
}

#[test]
fn a_missing_record_stops_the_run() {
    use carrick_ladder::{
        native::RecordError,
        programs::{Case, TargetArch, recorded},
        ready::{gate_records, missing_records_in, records_missing},
    };
    let ask = "ask-linux.sh".to_owned();
    let missing_err = || Some(RecordError::NoRecordYet { ask: ask.clone() });

    // 1. No record at all (missing on both CPUs).
    let both_missing = missing_records_in(vec![
        (Case::plain("forks"), TargetArch::X86_64, missing_err()),
        (Case::plain("forks"), TargetArch::Aarch64, missing_err()),
    ]);
    assert_eq!(both_missing.lines.len(), 2);
    assert_eq!(both_missing.cases, ["forks"]);
    let err = gate_records("work/one", &both_missing).expect_err("a missing record must fail");
    assert!(err.contains("forks on x86_64:"), "{err}");
    assert!(err.contains("forks on aarch64:"), "{err}");
    assert_eq!(err.lines().last(), Some("scripts/ask-linux.sh forks"));

    // 2. A record for one CPU only (present on x86_64, missing on aarch64, and vice versa).
    for (present, absent) in [
        (TargetArch::X86_64, TargetArch::Aarch64),
        (TargetArch::Aarch64, TargetArch::X86_64),
    ] {
        let one_missing = missing_records_in(vec![
            (Case::plain("heirs"), present, None),
            (Case::plain("heirs"), absent, missing_err()),
        ]);
        assert_eq!(one_missing.lines.len(), 1);
        let err = gate_records("work/one", &one_missing).expect_err("a missing record must fail");
        assert!(
            err.contains(&format!("heirs on {}:", absent.name())),
            "{err}"
        );
        assert_eq!(err.lines().last(), Some("scripts/ask-linux.sh heirs"));
    }

    // 3. Both CPUs present.
    let all_present = missing_records_in(vec![
        (Case::plain("hello"), TargetArch::X86_64, None),
        (Case::plain("hello"), TargetArch::Aarch64, None),
    ]);
    assert!(all_present.lines.is_empty());
    assert!(gate_records("work/one", &all_present).is_ok());

    // 4. A case allowed to have no record on a CPU (`limits` on x86_64) is excluded by `recorded`,
    //    and the live repo has zero missing records.
    assert!(
        !recorded(TargetArch::X86_64).any(|c| c.name == "limits"),
        "limits on x86_64 is allowed to have no record"
    );
    let live = records_missing().expect("repo records must be readable");
    assert!(
        live.lines.is_empty(),
        "clean repo should have all records: {:?}",
        live.lines
    );

    // 5. A batch/ branch always gets everything, whatever is missing.
    assert!(gate_records("batch/1231-0000", &both_missing).is_ok());
}

#[test]
fn workflow_records_lines_are_checked() {
    use carrick_ladder::ready::check_records_wiring;
    let good = "\njobs:\n  what:\n    timeout-minutes: 8\n    steps:\n      - id: tier\n        run: scripts/tier.sh\n      - if: steps.tier.outputs.records == 'true'\n        run: rustup toolchain install --no-self-update\n      - if: steps.tier.outputs.records == 'true'\n        run: cargo run --locked -p carrick-ladder --bin take_records -- --records \"$BRANCH\"\n  lint:\n    needs: what\n";
    assert!(check_records_wiring(good).is_ok());

    let no_gate = good.replace(
        "- if: steps.tier.outputs.records == 'true'\n        run: cargo run",
        "- run: cargo run",
    );
    check_records_wiring(&no_gate).expect_err("ungated records check must be refused");

    let no_install = good.replace(
        "run: rustup toolchain install --no-self-update",
        "run: true",
    );
    check_records_wiring(&no_install).expect_err("missing toolchain install gate must be refused");
}

#[test]
fn a_failing_or_garbled_awk_is_an_error() {
    let bin = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/tiers");
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    for (name, mode) in [
        ("tiers-awk-fails", "fail"),
        ("tiers-awk-bogus-kind", "bogus-kind"),
        ("tiers-awk-bogus-flag", "bogus-flag"),
    ] {
        let ours = folder(name, LIST);
        let mut sh = Command::new("sh");
        sh.arg(ours.join("scripts/tier.sh"))
            .args(DRAFT)
            .env("PATH", &path)
            .env("CARRICK_FAKE_AWK", mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut sh = sh.spawn().expect("sh");
        let mut input = sh.stdin.take().expect("a pipe");
        let _ = input.write_all(b"crates/a/src/lock.rs\n");
        drop(input);
        let out = sh.wait_with_output().expect("it ends");
        assert!(
            !out.status.success(),
            "{name}: tier.sh must fail when awk fails or prints nonsense, got stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

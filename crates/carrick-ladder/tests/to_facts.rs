//! The tool that turns the shared lists into files, and brings branches over that still have the lists: `scripts/to-facts` (#4994). It
//! goes when the last of those has landed, and then this goes with it.
#![cfg(unix)]
#[cfg(carrick_planted)]
use carrick_ladder::mistakes;
use carrick_ladder::{
    facts::gather::{Kind, gather, names},
    folder::Folder,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[path = "../../../scripts/to-facts/to-facts.rs"]
#[expect(dead_code, reason = "as a program it has a `main` too")]
mod to_facts;

/// Small ones, with everything in them that the tool knows.
const LISTS: &str = include_str!("to_facts/lists.txt");
/// What becomes of them.
const FILES: &str = include_str!("to_facts/files.txt");
/// A small `docs/linux.md`, with its tables.
const TABLES: &str = include_str!("to_facts/tables.txt");
/// What becomes of that.
const ENTRIES: &str = include_str!("to_facts/entries.txt");
const LADDER: &str = "crates/carrick-ladder";
const PAGE: &str = "docs/linux.md";

fn write(root: &Path, name: &str, text: &str) {
    let file = root.join(LADDER).join(name);
    fs::create_dir_all(file.parent().expect("a folder")).expect("our own folder");
    fs::write(file, text).expect("our own file");
}
/// Puts these lists into a folder, with a source for each program, and a page with tables.
fn lists(root: &Path, all: &str) {
    fs::create_dir_all(root.join("docs")).expect("our own folder");
    fs::write(root.join(PAGE), TABLES).expect("our own file");
    for file in all.split("==== ").skip(1) {
        let (name, text) = file.split_once('\n').expect("a name");
        write(root, name, text)
    }
    let programs = "again hello kill kills waits ctrel0 accessx select clockgetres futex";
    for name in programs.split(' ') {
        write(root, &format!("programs/{name}.rs"), "")
    }
}
/// Every file that is there now, as `files.txt` has them.
fn files(root: &Path) -> String {
    let ladder = root.join(LADDER);
    let mut all = String::new();
    for kind in Kind::ALL {
        for name in names(&ladder, kind).expect("our own files") {
            let file = format!("{}/{name}.rs", kind.folder());
            let text = fs::read_to_string(ladder.join(&file)).expect("our own file");
            let text = text.replace("use crate::facts::*;\n\n", "");
            all += &format!("==== {file}\n{text}")
        }
    }
    all
}

#[test]
fn every_entry_gets_into_a_file() {
    let folder = Folder::new("to-facts").expect("a folder");
    lists(&folder, LISTS);
    let notes = to_facts::convert(&folder).unwrap_or_else(|why| panic!("{why}"));
    let (now, want) = (files(&folder), FILES);
    assert!(now == want, "not as in files.txt:\n{now}");
    // Whatever has no reason of its own, a person has to look at.
    assert!(
        notes
            .iter()
            .any(|note| note.starts_with("waits: word a reason")),
        "{notes:?}"
    );
    for kind in Kind::ALL {
        gather(&folder.join(LADDER), kind).unwrap_or_else(|why| panic!("{why}"));
    }
}

#[test]
fn every_row_becomes_an_entry() {
    let folder = Folder::new("to-facts").expect("a folder");
    lists(&folder, LISTS);
    // Once for the tables, and then for a page that has none any more.
    for _ in 0..2 {
        to_facts::convert(&folder).unwrap_or_else(|why| panic!("{why}"));
        let now = fs::read_to_string(folder.join(PAGE)).expect("our own file");
        assert!(now == ENTRIES, "not as in entries.txt:\n{now}");
    }
}
/// A page that it doesn't understand stays, and so do the lists.
#[test]
fn a_row_that_it_doesnt_know_stops_it() {
    for (lacks, instead, says) in [
        (
            "| `write` | both |",
            "| `write` | arm64 |",
            "other columns than its table:  | `write` | arm64 | All of it |",
        ),
        (
            "| It comes later | Nobody waits |",
            "| It comes later |",
            "other columns than its table:  | **The signal at the end**",
        ),
        (
            "| **`rseq`** | ENOSYS |",
            "| **`rseq`** | ENOSYS",
            "what row is this?",
        ),
        ("code yet:", "code:", "what is this about the other calls?"),
        (
            "**Every other call answers ENOSYS.** For",
            "For",
            "this line about the other calls is left:  - On both CPUs: `faccessat`",
        ),
    ] {
        assert!(TABLES.contains(lacks), "{lacks}");
        let folder = Folder::new("to-facts").expect("a folder");
        lists(&folder, LISTS);
        let page = TABLES.replacen(lacks, instead, 1);
        fs::write(folder.join(PAGE), &page).expect("our own file");
        let said = to_facts::convert(&folder).expect_err(&format!("{instead} is no news to it"));
        assert!(said.contains(says), "{instead}: {said}");
        let now = fs::read_to_string(folder.join(PAGE)).expect("our own file");
        assert!(now == page, "it has changed the page");
        assert_eq!(
            names(&folder.join(LADDER), Kind::Programs).expect("none"),
            [""; 0]
        );
    }
}

/// It never guesses: nothing would show that it has guessed wrong.
#[test]
fn whatever_it_doesnt_know_stops_it() {
    for (lacks, instead, says) in [
        // Named, but nowhere run.
        (
            r#"&["kills"];"#,
            r#"&["kils"];"#,
            "no list of cases has kils",
        ),
        (
            r#"NOT_YET: &[&str] = &["waits"];"#,
            r#"NOT_YET: &[&str] = &["waits", "hello"];"#,
            "hello can't run yet, and lacks nothing",
        ),
        (
            r#"linux("kills")"#,
            r#"linux("kils")"#,
            "kills runs kills, and no list has that",
        ),
        (
            r#"linux("kill")"#,
            r#"arm("kill")"#,
            "what program is arm(\"kill\")?",
        ),
        (
            r#"until_5("select")"#,
            r#"until_4("select")"#,
            "until when is until_4(\"select\") unheard?",
        ),
        (
            "SLICE_3, SLICE_4]",
            "SLICE_3, SLICE_5]",
            "src/early.rs has no `const SLICE_5: `",
        ),
        (
            "    slice: 3,",
            "    slice: 3, //",
            "a comment behind an entry: //",
        ),
        ("Call::Kill,", "Kill,", "what call is Kill?"),
        (
            "&[Came::Refused, Came::Part]",
            "part()",
            "what does this arm do?  part()",
        ),
        (
            "not_ready: &[],\n    later: &[],",
            "not_ready: &[(\"a\", \"b\")],\n    later: &[],",
            "slice 3 has programs that aren't ready",
        ),
        (
            "    slice: 3,",
            "    slice: 3,\n    image: Image::Small,",
            "slice 3 has a field `image`, and no file has a place for that",
        ),
        (
            "Case::plain(\"accessx\"),",
            "Case::plain(\"accessx\"), Case::plain(\"kill\"),",
            "kill is on two lists of cases",
        ),
        (
            "pub const MILLIONS",
            "pub const BILLIONS",
            "src/refused.rs has no `pub const MILLIONS: `",
        ),
    ] {
        assert!(LISTS.contains(lacks), "{lacks}");
        let folder = Folder::new("to-facts").expect("a folder");
        lists(&folder, &LISTS.replacen(lacks, instead, 1));
        let said = to_facts::convert(&folder).expect_err(&format!("{instead} is no news to it"));
        assert!(said.contains(says), "{instead}: {said}");
        assert_eq!(
            names(&folder.join(LADDER), Kind::Programs).expect("none"),
            [""; 0]
        );
    }
}

/// A repository with the small lists on `main`, and ourselves as the author.
struct Repo(Folder);
impl Repo {
    fn new() -> Repo {
        let repo = Repo(Folder::new("to-facts-repo").expect("a folder"));
        lists(&repo.0, LISTS);
        repo.git(&["init", "-q", "-b", "main"]);
        repo.commit("the lists");
        repo
    }
    fn run(&self, mut command: Command) -> (bool, String) {
        command.current_dir(&*self.0);
        for name in ["GIT_AUTHOR", "GIT_COMMITTER"] {
            command.env(format!("{name}_NAME"), "somebody");
            command.env(format!("{name}_EMAIL"), "somebody@example.com");
        }
        for name in ["GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"] {
            command.env(name, "/dev/null");
        }
        let out = command.output().expect("it's installed");
        let said = [out.stdout, out.stderr].concat();
        (
            out.status.success(),
            String::from_utf8_lossy(&said).into_owned(),
        )
    }
    fn git(&self, args: &[&str]) {
        let mut git = Command::new("git");
        git.args(args);
        let (good, said) = self.run(git);
        assert!(good, "git {args:?}: {said}");
    }
    fn commit(&self, what: &str) {
        self.git(&["add", LADDER, PAGE]);
        self.git(&["commit", "-q", "-m", what]);
    }
    fn tool(&self, args: &[&str]) -> (bool, String) {
        let mut sh = Command::new("sh");
        let script = "../../scripts/to-facts/run.sh";
        sh.arg(Path::new(env!("CARGO_MANIFEST_DIR")).join(script))
            .args(args);
        self.run(sh)
    }
    fn tool_works(&self, args: &[&str]) {
        let (good, said) = self.tool(args);
        assert!(good, "{args:?}: {said}");
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(LADDER).join(name)
    }
    fn change(&self, name: &str, lacks: &str, instead: &str) {
        let text = fs::read_to_string(self.path(name)).expect("our own file");
        assert_eq!(text.matches(lacks).count(), 1, "{lacks}");
        fs::write(self.path(name), text.replace(lacks, instead)).expect("our own file");
    }
    fn change_page(&self, lacks: &str, instead: &str) {
        let text = fs::read_to_string(self.0.join(PAGE)).expect("our own file");
        assert_eq!(text.matches(lacks).count(), 1, "{lacks}");
        fs::write(self.0.join(PAGE), text.replace(lacks, instead)).expect("our own file");
    }
    /// A program and a call that carrick has now, on the old lists: at the place where everybody adds theirs.
    fn add_to_lists(&self, name: &str, call: &str) {
        write(&self.0, &format!("programs/{name}.rs"), "");
        let programs = "src/programs.rs";
        self.change(
            programs,
            "linux(\"kill\")",
            &format!("linux(\"kill\"), linux(\"{name}\")"),
        );
        let case = format!("    Case::plain(\"kill\"),\n    Case::plain(\"{name}\"),\n");
        self.change(programs, "    Case::plain(\"kill\"),\n", &case);
        self.change(
            programs,
            "    Call::Write,\n",
            &format!("    Call::Write,\n    Call::{call},\n"),
        );
        let arm = format!(
            "        // {name}(2) has it.\n        Call::{call} => &[Came::Refused],\n        // These want none.\n"
        );
        self.change("tests/stumble.rs", "        // These want none.\n", &arm);
    }
    /// The same as files.
    fn add_files(&self, name: &str, call: &str) {
        write(&self.0, &format!("programs/{name}.rs"), "");
        let program = format!("pub const PROGRAM: Program = Program::ours({name:?}, &[]);\n");
        write(&self.0, &format!("programs/facts/{name}.rs"), &program);
        let its = format!("pub const CALL: Works = Works::wants_none(Call::{call});\n");
        write(&self.0, &format!("calls/{name}.rs"), &its);
    }
    fn has(&self, kind: Kind, name: &str) -> bool {
        let ladder = self.0.join(LADDER);
        let text = gather(&ladder, kind).unwrap_or_else(|why| panic!("{why}"));
        text.contains(&format!("mod of_{name};"))
    }
    fn has_both(&self, name: &str) {
        for kind in Kind::ALL {
            assert!(self.has(kind, name), "{name} is lost")
        }
    }
}

/// Each of them has added a program and a call. On the lists, git would want a person for that.
#[test]
fn a_branch_with_lists_comes_over() {
    let repo = Repo::new();
    repo.git(&["checkout", "-q", "-b", "pipes"]);
    repo.add_to_lists("pipe", "Pipe");
    repo.commit("a program about pipes");
    repo.git(&["checkout", "-q", "main"]);
    repo.add_to_lists("poll", "Poll");
    repo.commit("a program about poll");
    let mut git = Command::new("git");
    git.args(["merge", "-q", "pipes"]);
    assert!(!repo.run(git).0, "then nobody needs the tool");
    repo.git(&["merge", "--abort"]);
    // Both change the page too, in rows that touch each other, and each has written one of the calls without code.
    repo.change_page("From a pipe.", "From a pipe and a file.");
    repo.change_page("`faccessat`, `statx`", "`statx`");
    repo.commit("read has files");
    repo.git(&["checkout", "-q", "pipes"]);
    repo.change_page(
        "| `write` | both | All of it |",
        "| `write` | both | Only to a pipe |",
    );
    repo.change_page("`faccessat`, `statx`", "`faccessat`");
    repo.commit("write has no files");
    repo.git(&["checkout", "-q", "main"]);

    repo.tool_works(&["lists"]);
    repo.git(&["commit", "-q", "-m", "files instead of lists"]);
    // From then on, two that each add a program have no file in common.
    repo.git(&["checkout", "-q", "-b", "times"]);
    repo.add_files("times", "Times");
    repo.commit("a program about times");
    repo.git(&["checkout", "-q", "main"]);
    repo.add_files("dup", "Dup");
    repo.commit("a program about dup");
    repo.git(&["merge", "-q", "-m", "both", "times"]);

    // In either direction: the branch gets `main`, or `main` gets the branch.
    for (here, other) in [("pipes", "main"), ("main", "pipes")] {
        repo.git(&["checkout", "-q", "-B", "both", here]);
        let (good, said) = repo.tool(&["merge", other]);
        assert!(good, "{here} and {other}: {said}");
        repo.git(&["commit", "-q", "--no-edit"]);
        repo.git(&["merge-base", "--is-ancestor", "main", "both"]);
        repo.git(&["merge-base", "--is-ancestor", "pipes", "both"]);
        for name in ["pipe", "poll", "times", "dup"] {
            repo.has_both(name)
        }
        let page = fs::read_to_string(repo.0.join(PAGE)).expect("the page");
        let read = "- **`read`:** From a pipe and a file.";
        assert!(page.contains(read), "{here} and {other}: {page}");
        let write = "- **`write`:** Only to a pipe.\n";
        assert!(page.contains(write), "{here} and {other}: {page}");
        let kills = fs::read_to_string(repo.path("programs/facts/kills.rs"));
        assert!(kills.expect("its file").contains("kills-abort"));
    }
}

/// What the tool can't know, a person decides, and git says where.
#[test]
fn a_real_conflict_is_left_to_a_person() {
    let repo = Repo::new();
    repo.git(&["checkout", "-q", "-b", "faster"]);
    repo.change("src/soft_arm64.rs", "it fills 32 MiB", "it fills 16 MiB");
    repo.commit("half of it");
    repo.git(&["checkout", "-q", "main"]);
    repo.change("src/soft_arm64.rs", "it fills 32 MiB", "it fills 64 MiB");
    repo.commit("twice as much");
    repo.tool_works(&["lists"]);
    repo.git(&["commit", "-q", "-m", "files instead of lists"]);
    repo.git(&["checkout", "-q", "faster"]);
    let (good, said) = repo.tool(&["merge", "main"]);
    assert!(!good, "{said}");
    assert!(said.contains("these need a person"), "{said}");
    assert!(said.contains("programs/facts/kill.rs"), "{said}");
    let text = fs::read_to_string(repo.path("programs/facts/kill.rs")).expect("its file");
    assert!(text.contains("16 MiB") && text.contains("64 MiB"), "{text}");
}

#[test]
fn a_branch_that_has_landed_has_nothing_to_bring() {
    let repo = Repo::new();
    repo.git(&["checkout", "-q", "-b", "landed"]);
    repo.git(&["checkout", "-q", "main"]);
    repo.tool_works(&["lists"]);
    repo.git(&["commit", "-q", "-m", "files instead of lists"]);
    repo.git(&["checkout", "-q", "landed"]);
    let (good, said) = repo.tool(&["merge", "main"]);
    assert!(
        !good && said.contains("has all of this branch already"),
        "{said}"
    );
}

/// The words are compared without the tool, so a mistake in it can't hide itself.
#[test]
fn a_page_that_has_lost_a_word_is_noticed() {
    let repo = Repo::new();
    repo.tool_works(&["lists"]);
    repo.git(&["commit", "-q", "-m", "files instead of lists"]);
    repo.tool_works(&["words", "main~1", "main"]);
    repo.change_page("Linux takes more", "Linux takes");
    repo.commit("a word less");
    let (good, said) = repo.tool(&["words", "main~2", "main"]);
    assert!(!good && said.contains("doesn't say the same"), "{said}");
}

/// It would mix what somebody has just written with what it writes itself.
#[test]
fn it_wants_a_clean_tree() {
    let repo = Repo::new();
    repo.change("src/soft_arm64.rs", "it fills 32 MiB", "it fills 16 MiB");
    for args in [&["lists"][..], &["merge", "main"]] {
        let (good, said) = repo.tool(args);
        assert!(!good && said.contains("commit first"), "{said}");
    }
}

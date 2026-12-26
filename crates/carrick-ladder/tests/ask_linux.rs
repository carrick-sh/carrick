//! `scripts/ask-linux.sh` and `scripts/take-records.sh`, up to where they would talk to GitHub. `tests/ask_linux/` has stand-ins for
//! `gh`, git and Cargo, so nothing here needs a network, waits, or writes into our tree.
#![cfg(not(target_os = "none"))]

use carrick_ladder::folder::Folder;
use std::{env, fs, path::Path, process::Command};

const HERE: &str = "abcdefabcdefabcdefabcdefabcdefabcdefabcd";

/// What came of a run of a script.
struct Ran {
    is_well: bool,
    said: String,
    room: Folder,
}
impl Ran {
    fn of(script: &str, args: &[&str], says: [(&str, &str); 2]) -> Ran {
        let ladder = Path::new(env!("CARGO_MANIFEST_DIR"));
        let stand_ins = ladder.join("tests/ask_linux");
        let path = env::var("PATH").expect("PATH");
        let room = Folder::new("ask-linux").expect("a folder");
        let ran = Command::new("sh")
            .arg(ladder.join("../../scripts").join(script))
            .args(args)
            .env("PATH", format!("{}:{path}", stand_ins.display()))
            .env("ROOM", &*room)
            .env_remove("GITHUB_REPOSITORY")
            .envs(says)
            .output()
            .expect("sh");
        let said = [ran.stdout, ran.stderr].concat();
        Ran {
            is_well: ran.status.success(),
            said: String::from_utf8(said).expect("text"),
            room,
        }
    }
    fn ask(args: &[&str], says: &str) -> Ran {
        Ran::of(
            "ask-linux.sh",
            args,
            [("SAYS", says), ("CONCLUSION", "success")],
        )
    }
    /// What a stand-in has written down, or nothing if nobody called it.
    fn wrote(&self, what: &str) -> String {
        fs::read_to_string(self.room.join(what)).unwrap_or_default()
    }
}

#[test]
fn it_asks_about_this_commit_and_takes_the_records_of_both_cpus() {
    let ran = Ran::ask(&["openat", "rename"], "");
    assert!(ran.is_well, "{}", ran.said);
    let starts = format!(
        "workflow run ask-linux.yml --repo carrick-sh/carrick --ref main --raw-field programs=openat rename --raw-field commit={HERE}\n"
    );
    let asked = ran.wrote("asked");
    assert!(asked.contains(&starts), "{asked}");
    assert_eq!(ran.wrote("taken"), "the log of x86-64\nthe log of arm64\n");
    // The first time GitHub doesn't answer, and the second time the run is still at it.
    assert_eq!(ran.wrote("slept"), "10\n10\n", "{}", ran.said);
}

#[test]
fn it_goes_on_with_a_run_that_somebody_else_has_started() {
    let ran = Ran::ask(&["--run", "777"], "");
    assert!(ran.is_well, "{}", ran.said);
    assert!(
        !ran.wrote("asked").contains("workflow run"),
        "it started another"
    );
    assert_eq!(ran.wrote("taken"), "the log of x86-64\nthe log of arm64\n");
}

/// Whoever has asked somebody else to start one doesn't know its number.
#[test]
fn it_finds_the_run_about_this_commit() {
    let ran = Ran::ask(&["--run"], "");
    assert!(ran.is_well, "{}", ran.said);
    let asked = ran.wrote("asked");
    assert!(!asked.contains("workflow run"), "it started another");
    let ours = format!("last) == \"{HERE}\")] | .[0].id // empty");
    let searches = asked.lines().filter(|line| line.contains(&ours));
    assert_eq!(searches.count(), 2, "it wasn't there at first: {asked}");
    assert_eq!(ran.wrote("taken"), "the log of x86-64\nthe log of arm64\n");
}

/// The records of another commit may be of other programs, or of ours run in another way.
#[test]
fn a_run_about_another_commit_is_refused() {
    let words = "is about commit 0123456789012345678901234567890123456789";
    for (script, args) in [
        ("ask-linux.sh", &["--run", "777"][..]),
        ("take-records.sh", &["777"]),
    ] {
        let ran = Ran::of(
            script,
            args,
            [("SAYS", "another commit"), ("CONCLUSION", "success")],
        );
        assert!(
            !ran.is_well && ran.said.contains(words),
            "{script}: {}",
            ran.said
        );
        assert_eq!(ran.wrote("taken"), "", "{script} takes its records");
        // GitHub answers the second time.
        assert!(
            ran.wrote("slept").len() <= "10\n".len(),
            "{script} waits for it all the same"
        );
    }
}

/// Some of its records may be right, so they are taken. But somebody has to look.
#[test]
fn a_red_run_is_an_error() {
    let says = [("SAYS", ""), ("CONCLUSION", "failure")];
    let ran = Ran::of("ask-linux.sh", &["openat", "rename"], says);
    let words = "not all is well with it: failure https://page";
    assert!(!ran.is_well && ran.said.contains(words), "{}", ran.said);
    assert_eq!(ran.wrote("taken"), "the log of x86-64\nthe log of arm64\n");
}

#[test]
fn whatever_stops_it_says_what_to_do() {
    for (args, says, words) in [
        (
            &["openat", "rename"][..],
            "not committed",
            "this is not:\n M crates/",
        ),
        (&["openat", "rename"], "not pushed", "Push it first"),
        (&["openat", "rename"], "no right", "Then: "),
        (&["openat", "rename"], "an old gh", "doesn't say which"),
        (&["openat", "rename"], "never answers", "--run 777"),
        (&["opneat"], "", "nobody has that one"),
        (&["--run", "x"], "", "no number of a run"),
        (&["--run"], "nobody asked", "tells of no run about"),
        (&["--runs"], "", "what is --runs?"),
        (&[], "", "which programs?"),
    ] {
        let ran = Ran::ask(args, says);
        assert!(!ran.is_well, "{args:?} {says}: {}", ran.said);
        assert!(ran.said.contains(words), "{args:?} {says}: {}", ran.said);
        assert!(!ran.said.contains("nobody expects"), "{}", ran.said);
        assert_eq!(ran.wrote("taken"), "", "{args:?} {says}: it takes records");
    }
}

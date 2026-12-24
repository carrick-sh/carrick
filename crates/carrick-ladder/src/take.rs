//! New records of real Linux, out of GitHub's log and into this tree. `scripts/take-records.sh` brings the log.
//!
//! A test that has no record for a case prints a new one in a single line: `tests/native.rs` for what must pass, and
//! `tests/native/early.rs` for what is only recorded.

use crate::{
    native::{NativeRecord, early_record_path, record_path},
    programs::TargetArch,
};
use carrick_wire::wrong;
use std::{collections::BTreeMap, fs, io, path::PathBuf};

/// Each new record, and where it belongs.
pub type New = BTreeMap<PathBuf, NativeRecord>;

/// All the records in a log. It is an error if one of them can't be ours: then the log is of something else, or cut off.
pub fn from_log(log: &str) -> Result<New, String> {
    let mut all = New::new();
    for line in log.lines() {
        let Some((path, record)) = from_line(line)? else {
            continue;
        };
        if let Some(other) = all.get(&path)
            && !same_answer(other, &record)
        {
            return Err(format!("the log has two answers for {}", path.display()));
        }
        all.insert(path, record);
    }
    Ok(all)
}
fn from_line(line: &str) -> Result<Option<(PathBuf, NativeRecord)>, String> {
    // The path is GitHub's, so only its end counts: `native/ARCH/NAME.json`.
    let (arch, name, json, path_of): (_, _, _, fn(&str, TargetArch) -> _) =
        if let Some((_, rest)) = line.split_once("MISSING RECORD ") {
            let (path, json) = rest.split_once(".json {").ok_or("a line is cut off")?;
            let mut parts = path.rsplit('/');
            let name = parts.next().unwrap_or_default();
            (parts.next().unwrap_or_default(), name, json, record_path)
        } else if let Some((_, rest)) = line.split_once("EARLY RECORD ") {
            let (case, json) = rest.split_once(" {").ok_or("a line is cut off")?;
            let (arch, name) = case.split_once(' ').ok_or("a line is cut off")?;
            (arch, name, json, early_record_path)
        } else {
            return Ok(None);
        };
    // It becomes the name of a file, and anybody's pull request can print something.
    let fine = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    if name.is_empty() || !name.chars().all(fine) {
        return Err(format!("no case is called {name:?}"));
    }
    let mut arches = TargetArch::ALL.into_iter();
    let arch = arches
        .find(|one| one.name() == arch)
        .ok_or_else(|| format!("no CPU is called {arch:?}"))?;
    let json = format!("{{{}", json.trim_end());
    let record: NativeRecord =
        serde_json::from_str(&json).map_err(|why| format!("the record of {name}: {why}"))?;
    if record.arch != arch.name() {
        return Err(format!("the record of {name} is of {}", record.arch));
    }
    Ok(Some((path_of(name, arch), record)))
}

fn same_answer(one: &NativeRecord, other: &NativeRecord) -> bool {
    let answer = |of: &NativeRecord| {
        let (out, err) = (of.stdout_sha256.clone(), of.stderr_sha256.clone());
        (of.status, out, err)
    };
    answer(one) == answer(other) || wrong!(AChangedAnswerIsTaken)
}

/// What speaks against taking them, a line for each. `old` has the record that is there now, and `program` the SHA-256 of
/// the committed program.
pub fn objections(
    new: &New,
    old: impl Fn(&PathBuf) -> Result<Option<NativeRecord>, String>,
    program: impl Fn(&NativeRecord) -> Option<String>,
) -> Vec<String> {
    let mut all = Vec::new();
    for (path, record) in new {
        let at = path.display();
        match old(path) {
            Ok(Some(old)) if !same_answer(&old, record) => all.push(format!(
                "{at}: Linux says something else than this record. It said:\n{}\nand now:\n{}",
                old.stdout.unwrap_or_default(),
                record.stdout.as_deref().unwrap_or_default()
            )),
            Ok(_) => {}
            Err(why) => all.push(format!("{at}: {why}")),
        }
        if program(record).as_ref() != Some(&record.program_sha256) {
            all.push(format!("{at}: the run had another {}", record.program))
        }
    }
    all
}

/// As it goes to a terminal. A log has what anybody's pull request prints, so nothing in it may steer the terminal.
pub fn shown(why: &str) -> String {
    let lines = why.lines().map(|line| line.escape_debug().to_string());
    lines.collect::<Vec<_>>().join("\n")
}

/// The record that is there now, if any. Neither it nor a folder of the records may be a link: that would lead elsewhere.
pub fn committed(path: &PathBuf) -> Result<Option<NativeRecord>, String> {
    // The file, `ARCH`, `recorded-only` and `native`, or one more that is no link either.
    for part in path.ancestors().take(4) {
        if part.is_symlink() {
            return Err(format!("{} is a link", part.display()));
        }
    }
    match fs::read_to_string(path) {
        Ok(json) => {
            let record = serde_json::from_str(&json);
            record.map(Some).map_err(|why| why.to_string())
        }
        Err(why) if why.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(why) => Err(why.to_string()),
    }
}

/// As a record's file has it.
pub fn text_of(record: &NativeRecord) -> String {
    let json = serde_json::to_string_pretty(record).expect("a record");
    format!("{json}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two lines are GitHub's of 2026-12-24, 15:29 UTC, one of each kind, with some of what stood around them.
    const LOG: &str = include_str!("take/log.txt");
    fn sha(record: &NativeRecord) -> Option<String> {
        Some(record.program_sha256.clone())
    }

    #[test]
    fn a_log_has_its_records() {
        let new = from_log(LOG).expect("both are whole");
        let want = [
            record_path("storm-exit-orphan", TargetArch::Aarch64),
            early_record_path("sysinfo", TargetArch::Aarch64),
        ];
        assert_eq!(new.keys().cloned().collect::<Vec<_>>(), want);
        let sysinfo = &new[&want[1]];
        let said = sysinfo.stdout.as_deref().unwrap_or_default();
        assert!(
            said.starts_with("its length 112\nright before a hole 0\n"),
            "{said}"
        );
        assert!(sysinfo.taken.is_some() && sysinfo.refused.is_some());
        assert_eq!(objections(&new, |_| Ok(None), sha), [""; 0]);
    }

    #[test]
    fn an_answer_that_changed_is_no_new_record() {
        let new = from_log(LOG).expect("both are whole");
        let storm = record_path("storm-exit-orphan", TargetArch::Aarch64);
        // The same record is fine, and so is one from another kernel.
        let mut old = new.clone();
        old.get_mut(&storm).expect("it is there").kernel = "6.12".into();
        let ask = |old: &New| objections(&new, |path| Ok(old.get(path).cloned()), sha);
        assert_eq!(ask(&old), [""; 0]);
        old.get_mut(&storm).expect("it is there").stdout_sha256 = "another".into();
        let said = ask(&old);
        assert!(
            said.len() == 1 && said[0].contains("Linux says something else"),
            "nobody saw that the answer changed: {said:?}"
        );
        // The same in one log.
        let two = format!("{LOG}{}", LOG.replace("\"code\":0", "\"code\":1"));
        from_log(&two).expect_err("two answers");
    }

    #[test]
    fn the_record_of_another_program_is_refused() {
        let new = from_log(LOG).expect("both are whole");
        let said = objections(&new, |_| Ok(None), |_| Some("another".into()));
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].contains("the run had another"), "{said:?}");
    }

    #[test]
    fn a_line_cant_name_any_file() {
        for (from, to) in [
            ("aarch64 sysinfo", "aarch64 ../../sysinfo"),
            ("aarch64 sysinfo", "riscv64 sysinfo"),
            ("aarch64 sysinfo", "x86_64 sysinfo"),
            ("aarch64/storm-exit-orphan.json", "aarch64/.json"),
            ("\"refused\":{", "\"refused\":"),
        ] {
            let log = LOG.replace(from, to);
            assert_ne!(log, LOG, "{from}");
            assert!(from_log(&log).is_err(), "{to} is fine");
        }
    }

    /// A path can't leave the folder of the records, whatever stands where the name should.
    #[test]
    fn a_record_stays_in_its_folder() {
        for name in [
            "..",
            "../orders",
            "/etc/orders",
            "a/../../orders",
            "a\\b",
            "a b",
            ".orders",
            "\u{1b}[2J",
        ] {
            for (from, to) in [
                (
                    "aarch64/storm-exit-orphan.json",
                    format!("aarch64/{name}.json"),
                ),
                ("aarch64 sysinfo", format!("aarch64 {name}")),
            ] {
                let log = LOG.replace(from, &to);
                assert_ne!(log, LOG, "{from}");
                // For the first kind only what is behind the last `/` counts, and that is the name of a file in the folder.
                let folder = record_path("any", TargetArch::Aarch64);
                let early = early_record_path("any", TargetArch::Aarch64);
                for path in from_log(&log).unwrap_or_default().keys() {
                    let at = path.parent();
                    assert!(at == folder.parent() || at == early.parent(), "{path:?}");
                    assert!(path.components().all(|part| part.as_os_str() != ".."));
                }
            }
        }
    }

    #[test]
    #[cfg(unix)]
    fn no_link_is_followed() {
        let folder = std::env::temp_dir().join(format!("take-{}", std::process::id()));
        let there = folder.join("there");
        fs::create_dir_all(&there).expect("a folder");
        let link = |from: &str| {
            let path = folder.join(from);
            std::os::unix::fs::symlink(&there, &path).expect("a link");
            path
        };
        // A link to a file that doesn't exist looks as if there were no record yet.
        let nowhere = there.join("nowhere.json");
        std::os::unix::fs::symlink(folder.join("else"), &nowhere).expect("a link");
        let asked = [
            nowhere,
            link("aarch64").join("new.json"),
            there.join("new.json"),
        ];
        let said = asked.map(|path| committed(&path).map(|old| old.is_none()));
        fs::remove_dir_all(&folder).expect("it was there");
        assert!(said[0].is_err() && said[1].is_err(), "{said:?}");
        assert_eq!(said[2], Ok(true));
    }

    #[test]
    fn a_log_cant_steer_the_terminal() {
        let mut new = from_log(LOG).expect("both are whole");
        let old = new.clone();
        for record in new.values_mut() {
            record.program = "x\u{1b}[2J".into();
            record.stdout = Some("one\u{1b}]0;title\u{7}\rtwo\u{202e}\nthree".into());
            record.stdout_sha256 = "another".into();
        }
        let said = objections(&new, |path| Ok(old.get(path).cloned()), |_| None);
        let said = shown(&said.join("\n"));
        assert!(
            said.contains("three") && said.contains("x\\u{1b}[2J"),
            "{said:?}"
        );
        let fine = |c: char| c == '\n' || (!c.is_control() && c != '\u{202e}');
        assert!(said.chars().all(fine), "the terminal obeys: {said:?}");
        // A line that isn't ours is refused with its name, and that is shown the same way.
        let why = from_log("EARLY RECORD aarch64 \u{1b}[2J {}").expect_err("no name");
        assert!(shown(&why).chars().all(fine));
    }

    /// Whoever commits a record from here changes no other byte.
    #[test]
    fn a_record_is_written_as_the_others_are() {
        for arch in TargetArch::ALL {
            let path = record_path("first_child", arch);
            let record = committed(&path).expect("it is whole").expect("it is there");
            let text = fs::read_to_string(&path).expect("it is there");
            assert_eq!(text_of(&record), text)
        }
    }
}

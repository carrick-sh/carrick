//! New records of real Linux, out of GitHub's log and into this tree. `scripts/take-records.sh` brings the log.
//!
//! A test that has no record for a case prints a new one in a single line: `tests/native.rs` for what must pass, and
//! `tests/native/early.rs` for what is only recorded. Anybody's pull request can print into a log. So a new record has to
//! pass what the tests want of a committed one, and only our own lists say which files there can be.

use crate::{
    ask::{Sum, WORDS},
    early::{Early, Image, SLICES},
    native::{
        Linux, NativeRecord, Refused, early_record_in, early_record_path, first_diff_line,
        is_asked, record_in, record_path, records_dir,
    },
    programs::{Case, Form, TargetArch, recorded},
    refused::is_unheard,
};
use carrick_wire::wrong;
use serde_json::{Map, Value};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

/// How a test prints a new record of a case that must pass.
pub fn line(case: &str, record: &NativeRecord) -> String {
    let path = record_path(case, arch_of(&record.arch).expect("a CPU of ours"));
    line_at(&path, record)
}
/// How a test prints a new record at a chosen record path.
pub fn line_at(path: &Path, record: &NativeRecord) -> String {
    format!("{MISSING}{} {}", path.display(), json(record))
}
/// The same for a case that is only recorded.
pub fn early_line(case: &str, record: &NativeRecord) -> String {
    format!("{EARLY}{} {case} {}", record.arch, json(record))
}
const MISSING: &str = "MISSING RECORD ";
const EARLY: &str = "EARLY RECORD ";
fn json(record: &NativeRecord) -> String {
    serde_json::to_string(record).expect("a record")
}
fn arch_of(name: &str) -> Option<TargetArch> {
    let mut all = TargetArch::ALL.into_iter();
    all.find(|arch| arch.name() == name)
}

/// What the tests that ask Linux say about it all, in the end.
pub fn words(log: &str) -> impl Iterator<Item = &str> {
    log.lines()
        .filter_map(|line| Some(line.split_once(WORDS)?.1.trim_end()))
}

/// Puts every new record of a log into this folder, as `native` has them, and says which files these are. If one of them
/// doesn't fit, it writes none. It is an error too if nobody asked Linux there, or if it lacks one that a test speaks of.
pub fn take(log: &str, native: &Path) -> Result<Vec<PathBuf>, String> {
    let mut new = from_log(log)?;
    let sums = words(log).filter_map(Sum::read);
    let (asked, says) = sums.fold((0, 0), |(asked, new), sum| {
        (asked + sum.asked, new + sum.new)
    });
    // A job that took too long has records and no sum.
    let has = log
        .lines()
        .filter(|line| line.contains(MISSING) || line.contains(EARLY))
        .count();
    if asked == 0 && has == 0 && !wrong!(NobodyWasAsked) {
        return Err("the log has no new record, and nobody asked Linux there".into());
    }
    if has < says {
        return Err(format!(
            "the log should have {says} new records, and has {has}"
        ));
    }
    let mut wrong = Vec::new();
    for (path, record) in &mut new {
        let at = native.join(path);
        let old = no_link(path, native).and_then(|()| there_is(&at));
        match old {
            Ok(None) => {}
            Ok(Some(old)) => {
                let changed = changes(&old, record);
                if !changed.is_empty() {
                    wrong.push(format!(
                        "{}: Linux says something else than this record. If you have changed the program and mean that, delete \
                         the record and take the run again.\n{}",
                        at.display(),
                        changed.join("\n")
                    ))
                }
                keep_what_was_heard(&old, record)
            }
            Err(why) => wrong.push(format!("{}: {why}", at.display())),
        }
    }
    if !wrong.is_empty() {
        return Err(wrong.join("\n"));
    }
    let new = new.iter().map(|(path, record)| {
        let text = serde_json::to_string_pretty(record).expect("a record");
        (native.join(path), format!("{text}\n"))
    });
    write_all(&new.collect::<Vec<_>>())
}

/// Each new record, and its file in the folder `native`.
type New = BTreeMap<PathBuf, NativeRecord>;

/// All the records in a log. It is an error if one of them can't be ours: then the log is of something else, or cut off.
fn from_log(log: &str) -> Result<New, String> {
    let mut all = New::new();
    for line in log.lines() {
        let Some((path, mut record)) = from_line(line)? else {
            continue;
        };
        if let Some(other) = all.get(&path) {
            if !changes(other, &record).is_empty() {
                return Err(format!("the log has two answers for {}", path.display()));
            }
            if !wrong!(TheSecondAnswerIsEnough) {
                keep_what_was_heard(other, &mut record)
            }
        }
        all.insert(path, record);
    }
    Ok(all)
}
fn from_line(line: &str) -> Result<Option<(PathBuf, NativeRecord)>, String> {
    let cut = "a line is cut off";
    // The path is GitHub's, so only its end counts: `ARCH/CASE.json`.
    let (early, arch, name, json) = if let Some((_, rest)) = line.split_once(MISSING) {
        let (path, json) = rest.split_once(".json {").ok_or(cut)?;
        let mut parts = path.rsplit('/');
        let name = parts.next().unwrap_or_default();
        (false, parts.next().unwrap_or_default(), name, json)
    } else if let Some((_, rest)) = line.split_once(EARLY) {
        let (case, json) = rest.split_once(" {").ok_or(cut)?;
        let (arch, name) = case.split_once(' ').ok_or(cut)?;
        (true, arch, name, json)
    } else {
        return Ok(None);
    };
    let arch = arch_of(arch).ok_or_else(|| format!("no CPU is called {arch:?}"))?;
    let json = format!("{{{}", json.trim_end());
    let (path, case, record) = if early {
        let cases = || SLICES.iter().flat_map(|early| early.cases(arch)).copied();
        let (case, older) = if let Some((case_name, version_text)) = name.split_once("-linux-") {
            let version = crate::facts::OlderLinuxVersion::parse(version_text).ok_or_else(|| {
                format!(
                    "invalid older Linux version {version_text:?} (must be MAJOR.MINOR before 7.0)"
                )
            })?;
            let case = named(case_name, cases())?;
            if !crate::facts::otherwise_on_linux(case.name)
                .iter()
                .any(|o| o.version == version && o.archs.contains(&arch))
            {
                return Err(format!(
                    "{case_name} does not list Linux {version} for {} in `otherwise_on_linux`",
                    arch.name()
                ));
            }
            (case, Some(version))
        } else {
            (named(name, cases())?, None)
        };
        // Each slice says in which image its cases run.
        let has = |early: &&Early| early.cases(arch).any(|one| one.name == case.name);
        let early = SLICES.iter().find(has).ok_or("no slice has it")?;
        let image = if wrong!(ARecordFitsAnyImage) {
            Image::Small
        } else {
            early.image
        };
        let now = Linux::taken(arch, image).map_err(|why| why.to_string())?;
        let record = early_record_in(&json, &case, arch, &now);
        if let (Some(version), Ok(record)) = (older, &record)
            && !version.matches(&record.kernel)
        {
            return Err(format!(
                "the record of {name}: kernel {:?} is not Linux {version}",
                record.kernel
            ));
        }
        let path = match older {
            Some(version) => crate::native::early_older_record_path(case.name, version, arch),
            None => early_record_path(case.name, arch),
        };
        (path, case, record)
    } else if let Some(case) = recorded(arch).find(|case| case.name == name) {
        let record = record_in(&json, &case, arch);
        (record_path(case.name, arch), case, record)
    } else if let Some((case_name, version_text)) = name.split_once("-linux-") {
        let version = crate::facts::OlderLinuxVersion::parse(version_text).ok_or_else(|| {
            format!("invalid older Linux version {version_text:?} (must be MAJOR.MINOR before 7.0)")
        })?;
        let case = named(case_name, recorded(arch))?;
        if !crate::facts::otherwise_on_linux(case.name)
            .iter()
            .any(|older| older.version == version && older.archs.contains(&arch))
        {
            return Err(format!(
                "{case_name} does not list Linux {version} for {} in `otherwise_on_linux`",
                arch.name()
            ));
        }
        let record = record_in(&json, &case, arch);
        if let Ok(ref record) = record
            && !version.matches(&record.kernel)
        {
            return Err(format!(
                "the record of {name}: kernel {:?} is not Linux {version}",
                record.kernel
            ));
        }
        (
            crate::native::older_record_path(case.name, version, arch),
            case,
            record,
        )
    } else {
        return Err(format!("no case on the list is called {name:?}"));
    };
    let record = record.map_err(|why| format!("the record of {name}: {why:?}"))?;
    // Only process 1 is refused anything: `agrees` in `tests/native.rs`. And to a few early ones nobody can listen.
    let not_asked = case.form != Form::First || (early && is_unheard(case.name));
    let nobody = not_asked && record.refused.is_none();
    if !nobody && !is_asked(&record, arch).map_err(|why| why.to_string())? {
        return Err(format!(
            "the record of {name}: its refused calls are another program's, or of another `refuses`"
        ));
    }
    let path = path.strip_prefix(records_dir()).expect("they are there");
    Ok(Some((path.to_owned(), record)))
}
fn named(name: &str, mut cases: impl Iterator<Item = Case>) -> Result<Case, String> {
    cases
        .find(|case| case.name == name)
        .ok_or_else(|| format!("no case on the list is called {name:?}"))
}

/// What the new record says otherwise, a line for each field. A field that is new to us counts too.
fn changes(old: &NativeRecord, new: &NativeRecord) -> Vec<String> {
    let mut all = Vec::new();
    let chance = match (&old.refused, &new.refused) {
        (Some(old), Some(new)) => by_chance(old, new),
        _ => Vec::new(),
    };
    let (was, mut is) = (what_it_says(old, &chance), what_it_says(new, &chance));
    if old.refused.is_none() {
        // Nobody had asked, so there is no answer that could change.
        is.remove("refused");
    }
    let mut names: Vec<_> = was.keys().chain(is.keys()).collect();
    names.sort();
    names.dedup();
    for name in names {
        match (was.get(name), is.get(name)) {
            (was, is) if was == is => {}
            (Some(Value::String(was)), Some(Value::String(is)))
                if name == "stdout" || name == "stderr" =>
            {
                all.push(format!("{name}: {}", first_diff_line(is, was)))
            }
            (was, is) => {
                let show = |one: Option<&Value>| one.map_or("nothing".into(), Value::to_string);
                all.push(format!("{name}: it was {}, and is {}", show(was), show(is)))
            }
        }
    }
    if wrong!(AChangedAnswerIsTaken) {
        all.clear()
    }
    all
}
/// The calls that came only sometimes, now or before. The other time they may be in any of the lists, or in none. But one that
/// nobody had heard before is a change, however seldom it comes.
fn by_chance(old: &Refused, new: &Refused) -> Vec<u32> {
    let known = old.calls();
    let now = new.sometimes.iter();
    let now = now.filter(|call| known.contains(call) || wrong!(ANewCallIsOnlySometimes));
    old.sometimes.iter().chain(now).copied().collect()
}
/// What has come only sometimes stays marked so, or the next record would be another one again by chance.
fn keep_what_was_heard(old: &NativeRecord, new: &mut NativeRecord) {
    if let (Some(old), Some(new)) = (&old.refused, &mut new.refused)
        && old.by_sha256 == new.by_sha256
    {
        let mut sometimes = [&old.sometimes[..], &new.sometimes].concat();
        sometimes.sort_unstable();
        sometimes.dedup();
        *new = Refused {
            sometimes: sometimes.clone(),
            ..new.without(&sometimes)
        }
    }
}
/// All of a record but what may be another in each run: the kernel's version, what ran the program, and these calls.
fn what_it_says(record: &NativeRecord, chance: &[u32]) -> Map<String, Value> {
    let mut record = record.clone();
    record.refused = record.refused.map(|refused| refused.without(chance));
    let Value::Object(mut all) = serde_json::to_value(record).expect("a record") else {
        unreachable!("a struct is an object")
    };
    all.remove("kernel");
    all.remove("taken");
    if let Some(Value::Object(refused)) = all.get_mut("refused") {
        refused.remove("by_sha256");
    }
    all
}

/// Neither the file nor a folder that it is in may be a link: that would lead elsewhere.
fn no_link(path: &Path, native: &Path) -> Result<(), String> {
    for part in path.ancestors().map(|part| native.join(part)) {
        if part.is_symlink() {
            return Err(format!("{} is a link", part.display()));
        }
    }
    Ok(())
}
fn there_is(path: &Path) -> Result<Option<NativeRecord>, String> {
    match fs::read_to_string(path) {
        Ok(json) => {
            let record = serde_json::from_str(&json);
            record.map(Some).map_err(|why| why.to_string())
        }
        Err(why) if why.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(why) => Err(why.to_string()),
    }
}

/// All of them are there, or none. Each is written beside its place first, and then they only have to be renamed.
fn write_all(files: &[(PathBuf, String)]) -> Result<Vec<PathBuf>, String> {
    let beside = |path: &Path| path.with_extension("json.new");
    let mut written = Vec::new();
    let mut all = Ok(());
    for (path, text) in files {
        let new = beside(path);
        let folder = path.parent().expect("a file is in a folder");
        // If that name is taken, somebody else is at it.
        let file = fs::create_dir_all(folder).and_then(|()| File::create_new(&new));
        all = file.and_then(|mut file| {
            written.push(new.clone());
            file.write_all(text.as_bytes())
        });
        if let Err(why) = &all {
            all = Err(io::Error::new(
                why.kind(),
                format!("{}: {why}", new.display()),
            ));
            break;
        }
    }
    let mut there = Vec::new();
    if all.is_ok() {
        for (path, _) in files {
            all = fs::rename(beside(path), path);
            if all.is_err() {
                break;
            }
            there.push(path.clone())
        }
    }
    let Err(why) = all else {
        return Ok(there);
    };
    for new in &written {
        // Those that have their place already are gone from here.
        _ = fs::remove_file(new)
    }
    let there: Vec<_> = there
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    if there.is_empty() {
        return Err(why.to_string());
    }
    Err(format!(
        "{why}\nbut these are written:\n{}",
        there.join("\n")
    ))
}

/// As it goes to a terminal: nothing in a log may steer that.
pub fn shown(why: &str) -> String {
    let lines = why.lines().map(|line| line.escape_debug().to_string());
    lines.collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        folder::Folder,
        native::{early_record_of, record_of, sha256_hex},
    };

    const ARCH: TargetArch = TargetArch::Aarch64;
    /// A case that must pass, and one that is only recorded. They are the committed ones.
    fn two() -> [NativeRecord; 2] {
        let must = named("wait4", recorded(ARCH)).expect("it is ours");
        let now = Linux::taken(ARCH, Image::Small).expect("the runner's files are committed");
        let early = SLICES.iter().flat_map(|early| early.cases(ARCH)).copied();
        let early = named("epoll", early).expect("it is ours");
        [
            record_of(&must, ARCH).expect("its record"),
            early_record_of(&early, ARCH, &now).expect("its record"),
        ]
    }
    /// As GitHub's log has them, with something else around.
    fn log(must: &NativeRecord, early: &NativeRecord) -> String {
        let time = "2026-12-24T15:29:51.3490678Z";
        let (must, early) = (line("wait4", must), early_line("epoll", early));
        // It is another folder there.
        let must = must.replace(&records_dir().display().to_string(), "/home/there/native");
        format!("{time} case=maps\n{time} {must}\n{time} {early}\n{time} test early::one ... ok\n")
    }
    /// The files that are there, with their text.
    fn all_in(folder: &Path) -> BTreeMap<PathBuf, String> {
        let mut all = BTreeMap::new();
        for one in fs::read_dir(folder).expect("a folder") {
            let path = one.expect("a file").path();
            if path.is_dir() {
                all.extend(all_in(&path))
            } else {
                let text = fs::read_to_string(&path).expect("text");
                all.insert(path, text);
            }
        }
        all
    }
    /// This log is refused with these words, and whatever was there is there as before.
    fn refused(log: &str, folder: &Path, says: &str) {
        let before = all_in(folder);
        let why = take(log, folder).expect_err("something is wrong");
        assert!(why.contains(says), "not {says:?} but {why}");
        assert_eq!(all_in(folder), before, "it wrote something");
    }

    /// Whoever commits a record from here changes no other byte, so they are written as all others are.
    #[test]
    fn a_log_has_its_records() {
        let folder = Folder::new("take").expect("a folder");
        let [must, early] = two();
        let log = log(&must, &early);
        let files = ["aarch64/wait4.json", "recorded-only/aarch64/epoll.json"];
        // The second time they are there already, and say the same.
        for _ in 0..2 {
            let taken = take(&log, &folder).expect("both are whole");
            assert_eq!(taken, files.map(|file| folder.join(file)));
            let want = files.map(|file| {
                let text = fs::read_to_string(records_dir().join(file)).expect("it is committed");
                (folder.join(file), text)
            });
            assert_eq!(all_in(&folder), BTreeMap::from(want));
        }
        refused("nothing\n", &folder, "no new record");
        // Somebody asked, and Linux said what the records say. Or there should be more than there is.
        let says = |same, asked, new| {
            let sum = Sum { same, asked, new };
            format!("2026-12-24T15:29:51.3490678Z {WORDS}aarch64: {sum}\r\n")
        };
        assert_eq!(take(&says(3, 3, 0), &folder), Ok(Vec::new()));
        assert_eq!(words(&says(3, 3, 0)).count(), 1);
        refused(&says(0, 0, 0), &folder, "nobody asked Linux there");
        refused(
            &says(2, 3, 1),
            &folder,
            "should have 1 new records, and has 0",
        );
        refused(
            &(log.clone() + &says(0, 3, 3)),
            &folder,
            "should have 3 new records, and has 2",
        );
        take(&(log + &says(1, 3, 2)), &folder).expect("both are there");
    }

    /// Each image has a record that is taken, also of a program that isn't ours. As if it came from any other image, it is refused.
    #[test]
    fn a_record_belongs_to_its_image() {
        let folder = Folder::new("take").expect("a folder");
        let taken = |image| Linux::taken(ARCH, image).expect("the runner's files are committed");
        for early in SLICES.iter() {
            let mut committed = early.cases(ARCH).filter_map(|case| {
                let there = early_record_path(case.name, ARCH).exists();
                there.then(|| {
                    early_record_of(case, ARCH, &taken(early.image)).map(|its| (case, its))
                })
            });
            let its = committed.next().expect("it has a record");
            let (case, record) = its.expect("it is as the tests want it");
            let line = early_line(case.name, &record);
            assert_eq!(take(&line, &folder).expect("it is of this image").len(), 1);
            for other in SLICES.iter().filter(|other| other.image != early.image) {
                let mut record = record.clone();
                record.taken = Some(taken(other.image));
                refused(&early_line(case.name, &record), &folder, "TakenOtherwise");
            }
        }
    }

    #[test]
    fn an_answer_that_changed_is_no_new_record() {
        let folder = Folder::new("take").expect("a folder");
        let [must, early] = two();
        let there = folder.join("aarch64/wait4.json");
        let is_there = |old: &NativeRecord| {
            fs::create_dir_all(there.parent().expect("a folder")).expect("a folder");
            fs::write(&there, json(old)).expect("a file");
        };
        type Change = fn(&mut NativeRecord);
        let changes: [(&str, Change); 7] = [
            ("stdout: line 1: want", |old| {
                old.stdout = Some("another\n".into())
            }),
            ("stdout_bytes: it was 1,", |old| old.stdout_bytes = 1),
            ("stderr_sha256: it was", |old| {
                old.stderr_sha256 = "0".into()
            }),
            ("args: it was [\"x\"]", |old| old.args = vec!["x".into()]),
            ("env: it was [\"X=1\"]", |old| old.env = vec!["X=1".into()]),
            ("brings: it was", |old| {
                old.brings.insert("x".into(), "0".into());
            }),
            ("refused: it was", |old| {
                old.refused.as_mut().expect("it was asked").noticed.pop();
            }),
        ];
        for (says, change) in changes {
            let mut old = must.clone();
            change(&mut old);
            is_there(&old);
            // The other one is new, and isn't written either.
            let why = take(&log(&must, &early), &folder);
            assert!(why.is_err(), "nobody saw that the answer changed: {says}");
            refused(&log(&must, &early), &folder, says);
        }
        // Another kernel and another runner say nothing, and neither does a record that nobody had asked about its calls.
        let mut old = must.clone();
        old.kernel = "6.12".into();
        old.refused.as_mut().expect("it was asked").by_sha256 = "0".into();
        is_there(&old);
        take(&log(&must, &early), &folder).expect("it is the same answer");
        old.refused = None;
        is_there(&old);
        take(&log(&must, &early), &folder).expect("it is the same answer");
        let now = there_is(&there).expect("it is whole").expect("it is there");
        assert_eq!(now, must);
    }

    /// In one run a thread gets to its call before the program ends, and in the next one it doesn't.
    #[test]
    fn a_call_that_comes_only_sometimes_is_no_change() {
        const CALL: u32 = 115;
        let folder = Folder::new("ladder-take").expect("a folder");
        let there = folder.join("aarch64/wait4.json");
        fs::create_dir_all(there.parent().expect("a folder")).expect("a folder");
        let [must, early] = two();
        // What the program does each time, and with this call: in no list, in each of them.
        let lists = |which: usize| {
            let mut record = must.clone();
            let refused = record.refused.as_mut().expect("it was asked");
            assert!(!refused.calls().contains(&CALL), "it does make that call");
            let list = match which {
                0 => return record,
                1 => &mut refused.noticed,
                2 => &mut refused.unnoticed,
                _ => &mut refused.sometimes,
            };
            list.push(CALL);
            list.sort_unstable();
            record
        };
        let [none, noticed, unnoticed, sometimes] = [0, 1, 2, 3].map(lists);
        let taken = |old: &NativeRecord, new: &NativeRecord| {
            fs::write(&there, json(old)).expect("a file");
            take(&log(new, &early), &folder)?;
            Ok::<_, String>(there_is(&there)?.expect("it is there"))
        };
        // Once it was marked, it may be anywhere, and stays marked. It is also marked if it came each time before.
        for (old, new) in [
            (&sometimes, &none),
            (&sometimes, &noticed),
            (&sometimes, &unnoticed),
            (&sometimes, &sometimes),
            (&noticed, &sometimes),
            (&unnoticed, &sometimes),
        ] {
            assert_eq!(taken(old, new).expect("it is no change"), sometimes);
        }
        // One log may have it twice: two jobs asked Linux about the same case.
        let both = |first, second| format!("{}{}", log(first, &early), log(second, &early));
        for (first, second) in [(&sometimes, &noticed), (&noticed, &sometimes)] {
            fs::remove_file(&there).expect("it's from before");
            take(&both(first, second), &folder).expect("it is one answer");
            let there = there_is(&there).expect("it can be read");
            assert_eq!(there.as_ref(), Some(&sometimes), "the mark is lost");
        }
        // Nobody had heard it, or nobody hears it any more although it came each time.
        for new in [&noticed, &unnoticed, &sometimes] {
            let why = taken(&none, new).expect_err("nobody saw the new call");
            assert!(why.contains("refused: it was"), "{why}");
        }
        for old in [&noticed, &unnoticed] {
            let why = taken(old, &none).expect_err("a call is gone");
            assert!(why.contains("refused: it was"), "{why}");
        }
        // Without it the program said something else before, and now it doesn't.
        assert!(
            taken(&noticed, &unnoticed).is_err(),
            "nobody saw the change"
        );
    }

    #[test]
    fn a_record_that_doesnt_fit_itself_is_refused() {
        let folder = Folder::new("take").expect("a folder");
        let [must, early] = two();
        type Change = fn(&mut NativeRecord);
        let changes: [(&str, Change); 7] = [
            ("OutputMismatch", |new| new.stdout_sha256 = "0".repeat(64)),
            ("OutputMismatch", |new| new.stdout_bytes += 1),
            ("OutputMismatch", |new| new.stdout = None),
            ("OutputMismatch", |new| new.stderr = None),
            ("ProgramMismatch", |new| {
                new.program_sha256 = sha256_hex(b"x")
            }),
            ("ProgramNameMismatch", |new| new.program = "epoll".into()),
            ("CaseMismatch", |new| new.args = vec!["x".into()]),
        ];
        for (says, change) in changes {
            let mut new = must.clone();
            change(&mut new);
            refused(&log(&new, &early), &folder, says);
        }
        // Its refused calls were another program's, or nobody had asked.
        let of_another = early.refused.clone();
        for list in [of_another, None] {
            let new = NativeRecord {
                refused: list,
                ..must.clone()
            };
            refused(&log(&new, &early), &folder, "another program's");
        }
        // An early one also says how it was run.
        let mut new = early;
        new.taken.as_mut().expect("it says so").runs = 1;
        refused(&log(&must, &new), &folder, "TakenOtherwise");
    }

    /// What stands where the name should can't lead anywhere else, for only the names on our lists are any good.
    #[test]
    fn a_line_cant_name_any_file() {
        let folder = Folder::new("take").expect("a folder");
        let [must, early] = two();
        let log = log(&must, &early);
        for (from, to, says) in [
            ("aarch64/wait4.json", "aarch64/../wait4.json", "no CPU"),
            ("aarch64/wait4.json", "aarch64/...json", "no case"),
            ("aarch64/wait4.json", "aarch64/new.json", "no case"),
            ("aarch64/wait4.json", "x86_64/wait4.json", "ArchMismatch"),
            ("aarch64 epoll", "aarch64 ../epoll", "no case"),
            ("aarch64 epoll", "aarch64 /etc/epoll", "no case"),
            ("aarch64 epoll", "aarch64 wait4", "no case"),
            ("aarch64 epoll", "riscv64 epoll", "no CPU"),
            ("aarch64 epoll {", "aarch64 epoll", "cut off"),
            ("\"refused\":{", "\"refused\":", "Json"),
        ] {
            let other = log.replace(from, to);
            assert_ne!(other, log, "{from}");
            refused(&other, &folder, says);
        }
    }

    #[test]
    fn no_link_is_followed() {
        let [must, early] = two();
        let log = log(&must, &early);
        let elsewhere = Folder::new("elsewhere").expect("a folder");
        for link in [
            "aarch64",
            "aarch64/wait4.json",
            "recorded-only",
            "recorded-only/aarch64",
            "recorded-only/aarch64/epoll.json",
        ] {
            let folder = Folder::new("take").expect("a folder");
            let link = folder.join(link);
            fs::create_dir_all(link.parent().expect("a folder")).expect("a folder");
            // For a file this leads nowhere yet, and looks as if there were no record.
            let to = if link.extension().is_some() {
                elsewhere.join("new")
            } else {
                elsewhere.to_path_buf()
            };
            std::os::unix::fs::symlink(to, &link).expect("a link");
            let why = take(&log, &folder).expect_err("there is a link");
            assert!(why.contains("is a link"), "{why}");
            assert_eq!(all_in(&elsewhere), BTreeMap::new());
        }
    }

    /// The disk is full when the second one is written, or whatever else can happen there.
    #[test]
    fn all_are_written_or_none() {
        let folder = Folder::new("take").expect("a folder");
        let [must, early] = two();
        let taken = folder.join("recorded-only/aarch64/epoll.json.new");
        fs::create_dir_all(taken.parent().expect("a folder")).expect("a folder");
        fs::write(&taken, "somebody else's").expect("a file");
        refused(&log(&must, &early), &folder, "epoll.json.new");
    }

    #[test]
    fn an_older_linux_record_must_be_named_and_match_its_kernel() {
        let folder = Folder::new("take-older").expect("a folder");
        let pipe = crate::programs::Case::plain("pipe_efault");
        let v612 = crate::facts::OlderLinuxVersion::new(6, 12);
        let record = crate::native::record_of_on_linux(
            &pipe,
            TargetArch::X86_64,
            "6.12.115+deb13.1-cloud-amd64",
        )
        .expect("pipe_efault 6.12 record");
        // Named on x86_64, matching kernel: accepted.
        let good_path = crate::native::older_record_path("pipe_efault", v612, TargetArch::X86_64);
        let good_log = format!("{}\n", line_at(&good_path, &record));
        assert!(take(&good_log, &folder).is_ok());
        // 7.0 or bare major rejected.
        let bad_ver = PathBuf::from("native/x86_64/pipe_efault-linux-7.0.json");
        let why = take(&format!("{}\n", line_at(&bad_ver, &record)), &folder)
            .expect_err("7.0 must be refused");
        assert!(why.contains("invalid older Linux version"), "{why}");
        // Unnamed case rejected.
        let unnamed = PathBuf::from("native/x86_64/hello-linux-6.12.json");
        let why = take(&format!("{}\n", line_at(&unnamed, &record)), &folder)
            .expect_err("unnamed case must be refused");
        assert!(why.contains("does not list Linux 6.12"), "{why}");
        // Wrong kernel release rejected.
        let mut wrong_kernel = record;
        wrong_kernel.kernel = "7.0.0-1020-azure".into();
        let why = take(
            &format!("{}\n", line_at(&good_path, &wrong_kernel)),
            &folder,
        )
        .expect_err("wrong kernel must be refused");
        assert!(why.contains("is not Linux 6.12"), "{why}");

        // Early (recorded-only) cases enforce the same rules.
        let pidfd = crate::programs::Case::plain("pidfd_wakes");
        let now = crate::native::Linux::taken(TargetArch::X86_64, crate::early::Image::Small)
            .expect("runner files");
        let early_record =
            crate::native::early_older_record_of(&pidfd, v612, TargetArch::X86_64, &now)
                .expect("pidfd_wakes 6.12 record");
        let early_log = format!(
            "EARLY RECORD x86_64 pidfd_wakes-linux-6.12 {}\n",
            serde_json::to_string(&early_record).expect("json"),
        );
        assert!(take(&early_log, &folder).is_ok());
        // Unnamed early case rejected.
        let early_unnamed = format!(
            "EARLY RECORD x86_64 epoll-linux-6.12 {}\n",
            serde_json::to_string(&early_record).expect("json"),
        );
        let why = take(&early_unnamed, &folder).expect_err("unnamed early case must be refused");
        assert!(why.contains("does not list Linux 6.12"), "{why}");
        // Wrong kernel release for early case rejected.
        let mut early_wrong_kernel = early_record;
        early_wrong_kernel.kernel = "7.0.0-1020-azure".into();
        let early_bad_kernel = format!(
            "EARLY RECORD x86_64 pidfd_wakes-linux-6.12 {}\n",
            serde_json::to_string(&early_wrong_kernel).expect("json"),
        );
        let why = take(&early_bad_kernel, &folder).expect_err("wrong early kernel must be refused");
        assert!(why.contains("is not Linux 6.12"), "{why}");
    }

    #[test]
    fn a_log_cant_steer_the_terminal() {
        let folder = Folder::new("take").expect("a folder");
        let [must, early] = two();
        let evil = "x\u{1b}[2J\u{1b}]0;title\u{7}\r\u{202e}y";
        let fine = |c: char| c == '\n' || (!c.is_control() && c != '\u{202e}');
        let mut new = must.clone();
        new.program = evil.into();
        let other_name = log(&must, &early).replace("aarch64 epoll", &format!("aarch64 {evil}"));
        for log in [log(&new, &early), other_name] {
            let why = shown(&take(&log, &folder).expect_err("it isn't ours"));
            assert!(why.contains("title"), "{why:?}");
            assert!(why.chars().all(fine), "the terminal obeys: {why:?}");
        }
        assert_eq!(shown(evil).matches("\\u{1b}").count(), 2);
    }

    #[test]
    fn a_record_that_cant_go_on_is_refused() {
        let folder = Folder::new("take-cant-go-on").expect("a folder");
        let [must, early] = two();
        let bad_text = "this program can't go on. It has come to line 9\n";
        let bad_sha = crate::native::sha256_hex(bad_text.as_bytes());
        let bad_bytes = bad_text.len() as u64;

        // Rejected when present on stdout.
        let mut bad_stdout = must.clone();
        bad_stdout.stdout = Some(bad_text.to_owned());
        bad_stdout.stdout_bytes = bad_bytes;
        bad_stdout.stdout_sha256 = bad_sha.clone();
        let why = take(&log(&bad_stdout, &early), &folder)
            .expect_err("cant go on record must be refused");
        assert!(why.contains("CantGoOn"), "expected CantGoOn: {why}");
        assert!(why.contains(&must.program), "must name the case: {why}");

        // Rejected when present on stderr too.
        let mut bad_stderr = must.clone();
        bad_stderr.stderr = Some(bad_text.to_owned());
        bad_stderr.stderr_bytes = bad_bytes;
        bad_stderr.stderr_sha256 = bad_sha;
        let why = take(&log(&bad_stderr, &early), &folder)
            .expect_err("cant go on record must be refused");
        assert!(why.contains("CantGoOn"), "expected CantGoOn: {why}");
        assert!(why.contains(&must.program), "must name the case: {why}");
    }

    #[test]
    fn no_committed_record_says_cant_go_on() {
        fn walk(dir: &Path, bad: &mut Vec<PathBuf>) {
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, bad);
                } else if path.extension().is_some_and(|e| e == "json")
                    && let Ok(text) = fs::read_to_string(&path)
                    && text.contains(crate::native::CANT_GO_ON)
                {
                    bad.push(path);
                }
            }
        }
        let mut bad = Vec::new();
        walk(&records_dir(), &mut bad);
        assert!(
            bad.is_empty(),
            "committed records must not contain `{}`: {bad:?}",
            crate::native::CANT_GO_ON
        );
    }
}

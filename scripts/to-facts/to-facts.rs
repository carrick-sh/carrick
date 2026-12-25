//! Turns the shared lists of the ladder's programs and calls into a file for each: carrick-ladder's `src/facts.rs` (#4994).
//!
//! `run.sh` builds it and runs it, on `main` once and on each branch that began before that. It changes the files below the folder
//! that it's given, and says what somebody should word better. It stops at the first thing that it doesn't understand, so nothing
//! gets lost on the way.
use std::{
    collections::BTreeMap,
    env, fs, io,
    ops::Range,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

pub type Result<T> = std::result::Result<T, String>;

/// Only the tests plant mistakes here.
#[cfg(not(carrick_planted))]
macro_rules! wrong {
    ($name:ident) => {
        false
    };
}
#[cfg(carrick_planted)]
use carrick_wire::wrong;

/// The tables of `docs/linux.md`.
#[path = "page.rs"]
mod page;

const LADDER: &str = "crates/carrick-ladder";
const PAGE: &str = "docs/linux.md";

pub fn main() -> ExitCode {
    let Some(root) = env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("to-facts needs the folder of a carrick");
        return ExitCode::FAILURE;
    };
    match convert(&root) {
        Ok(notes) => {
            notes.iter().for_each(|note| println!("{note}"));
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("to-facts: {why}");
            ExitCode::FAILURE
        }
    }
}

/// Brings over whatever still has the old form: the ladder's lists, and the tables of `docs/linux.md`. Gives back what somebody
/// should look at.
pub fn convert(root: &Path) -> Result<Vec<String>> {
    let page = root.join(PAGE);
    let text = fs::read_to_string(&page).map_err(|why| format!("{PAGE}: {why}"))?;
    let new = page::convert(&text)?;
    let ladder = root.join(LADDER);
    let notes = match ladder.join("programs/facts").exists() {
        true => Vec::new(),
        false => lists(&ladder)?,
    };
    if new != text {
        fs::write(&page, new).map_err(|why| format!("{PAGE}: {why}"))?;
    }
    Ok(notes)
}
/// Reads all lists, and writes the files and what the lists become.
fn lists(ladder: &Path) -> Result<Vec<String>> {
    let mut tree = Tree::read(ladder)?;
    let mut all = All::default();
    all.programs(&mut tree)?;
    all.early(&mut tree)?;
    all.stumble(&mut tree)?;
    all.refused(&mut tree)?;
    all.others(&mut tree)?;
    all.write(ladder)?;
    tree.write(ladder)?;
    Ok(all.notes)
}

// ---- Text ----

/// The files with lists, as they are being changed.
struct Tree(BTreeMap<&'static str, String>);
const PROGRAMS: &str = "src/programs.rs";
const EARLY: &str = "src/early.rs";
const REFUSED: &str = "src/refused.rs";
const SOFT: &str = "src/soft_arm64.rs";
const STUMBLE: &str = "tests/stumble.rs";
const NATIVE: &str = "tests/native.rs";
/// It has no list, but goes through one.
const RUNS_THEM: &str = "tests/children.rs";

impl Tree {
    fn read(ladder: &Path) -> Result<Tree> {
        let read = |file: &'static str| {
            let text = fs::read_to_string(ladder.join(file));
            Ok((file, text.map_err(|why| format!("{file}: {why}"))?))
        };
        let files = [PROGRAMS, EARLY, REFUSED, SOFT, STUMBLE, NATIVE, RUNS_THEM];
        files.into_iter().map(read).collect::<Result<_>>().map(Tree)
    }
    fn write(&self, ladder: &Path) -> Result<()> {
        for (file, text) in &self.0 {
            fs::write(ladder.join(file), text).map_err(|why| format!("{file}: {why}"))?
        }
        let files: Vec<_> = self.0.keys().map(|file| ladder.join(file)).collect();
        rustfmt(&files)
    }
    fn text(&mut self, file: &'static str) -> &mut String {
        self.0.get_mut(file).expect("one of our files")
    }
    /// Takes out the item that begins with this line, and its documentation, and puts this in its place.
    fn replace(&mut self, file: &'static str, begin: &str, with: &str) -> Result<String> {
        self.swap(file, begin, with, true)
    }
    /// The same, but its documentation stays.
    fn redefine(&mut self, file: &'static str, begin: &str, with: &str) -> Result<String> {
        self.swap(file, begin, with, false)
    }
    fn swap(&mut self, file: &'static str, begin: &str, with: &str, docs: bool) -> Result<String> {
        let text = self.text(file);
        let place = item(text, begin).ok_or_else(|| format!("{file} has no `{begin}`"))?;
        let old = text[place.clone()].to_owned();
        let mut start = place.start;
        if docs {
            start = before_docs(text, start)
        }
        let mut end = place.end;
        if with.is_empty() {
            end += text[end..]
                .chars()
                .take_while(|c| *c == '\n')
                .count()
                .min(1)
        }
        text.replace_range(start..end, with);
        Ok(old)
    }
    /// Takes these names out of an import.
    fn no_more(&mut self, file: &'static str, begin: &str, names: &[&str]) -> Result<()> {
        let text = self.text(file);
        let place = item(text, begin).ok_or_else(|| format!("{file} has no `{begin}`"))?;
        let list = text[place.clone()]
            .split_once('{')
            .and_then(|(_, list)| list.split_once('}'));
        let (list, _) = list.ok_or("an import without a list")?;
        let list: Vec<_> = list
            .split(',')
            .map(str::trim)
            .filter(|one| !one.is_empty())
            .collect();
        if let Some(name) = names.iter().find(|name| !list.contains(name)) {
            return Err(format!("{file} imports no {name}"));
        }
        let rest: Vec<_> = list
            .into_iter()
            .filter(|one| !names.contains(one))
            .collect();
        text.replace_range(place, &format!("{begin}{}}};", rest.join(", ")));
        Ok(())
    }
    fn has(&self, file: &'static str, begin: &str) -> bool {
        item(&self.0[file], begin).is_some()
    }
}

/// What the scanner is in the middle of.
fn skip(text: &str, at: usize) -> Option<usize> {
    let rest = &text[at..];
    if rest.starts_with("//") {
        return Some(at + rest.find('\n').unwrap_or(rest.len()));
    }
    if rest.starts_with('"') {
        let mut escaped = false;
        for (n, c) in rest.char_indices().skip(1) {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => return Some(at + n + 1),
                _ => {}
            }
        }
        return Some(text.len());
    }
    None
}
/// From this line to the end of what it begins: a `;`, or the `}` of a function.
fn item(text: &str, begin: &str) -> Option<Range<usize>> {
    let start = if text.starts_with(begin) {
        0
    } else {
        text.find(&format!("\n{begin}"))? + 1
    };
    let is_function = begin.contains("fn ");
    let mut depth = 0;
    let mut at = start;
    while at < text.len() {
        if let Some(behind) = skip(text, at) {
            at = behind;
            continue;
        }
        let c = text[at..].chars().next()?;
        at += c.len_utf8();
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' => depth -= 1,
            '}' => {
                depth -= 1;
                if depth == 0 && is_function {
                    return Some(start..at);
                }
            }
            ';' if depth == 0 => return Some(start..at),
            _ => {}
        }
    }
    None
}
/// Where the documentation and the attributes of the item at this place begin.
fn before_docs(text: &str, mut start: usize) -> usize {
    while let Some(line) = text[..start].strip_suffix('\n') {
        let begin = line.rfind('\n').map_or(0, |at| at + 1);
        if !line[begin..].starts_with("///") && !line[begin..].starts_with("#[") {
            break;
        }
        start = begin
    }
    start
}

/// One entry of a list.
#[derive(Clone, Debug)]
struct Entry {
    /// The lines of the comment right before it, without `//`.
    own: Vec<String>,
    /// The last comment before it, which may be about several.
    group: String,
    text: String,
}
/// What stands between the brackets of a list. `of` is all of its item.
fn entries(of: &str) -> Result<Vec<Entry>> {
    let value = of.find(" = ").ok_or("a list without a value")? + 3;
    let open = value + of[value..].find('[').ok_or("a list without brackets")?;
    inside(&of[open..])
}
/// The parts of a text that begins with a bracket, between commas.
fn inside(text: &str) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let (mut own, mut group) = (Vec::new(), String::new());
    let (mut depth, mut at, mut from) = (1, 1, None);
    let mut end_of_line = false;
    while at < text.len() {
        let rest = &text[at..];
        let c = rest.chars().next().ok_or("text that ends in a letter")?;
        if let Some(behind) = skip(text, at) {
            if rest.starts_with("//") && from.is_none() {
                if end_of_line {
                    return Err(format!("a comment behind an entry: {}", &text[at..behind]));
                }
                own.push(text[at + 2..behind].trim().to_owned())
            } else if from.is_none() {
                from = Some(at)
            }
            at = behind;
            continue;
        }
        let ends = depth == 1 && matches!(c, ',' | ']' | '}' | ')');
        if ends {
            if let Some(from) = from.take() {
                if !own.is_empty() {
                    group = own.join(" ")
                }
                entries.push(Entry {
                    own: std::mem::take(&mut own),
                    group: group.clone(),
                    text: text[from..at].trim().to_owned(),
                });
                end_of_line = c == ','
            }
            if c != ',' {
                return match own.is_empty() {
                    true => Ok(entries),
                    false => Err(format!("a comment about nothing: {own:?}")),
                };
            }
        } else {
            match c {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                '\n' => end_of_line = false,
                _ => {}
            }
            if !c.is_whitespace() && from.is_none() {
                from = Some(at)
            }
        }
        at += c.len_utf8()
    }
    Err("a list without an end".to_owned())
}
/// What stands between the first two quotes.
fn quoted(text: &str) -> Result<String> {
    let mut parts = text.split('"');
    let found = parts.nth(1).ok_or_else(|| format!("no name in {text}"))?;
    Ok(found.to_owned())
}
fn quoted_after(text: &str, what: &str) -> Option<String> {
    quoted(&text[text.find(what)? + what.len()..]).ok()
}
fn rustfmt(files: &[PathBuf]) -> Result<()> {
    let ran = Command::new("rustfmt")
        .args(["--edition", "2024"])
        .args(files)
        .output()
        .map_err(|why| format!("rustfmt: {why}"))?;
    match ran.status.success() {
        true => Ok(()),
        false => Err(String::from_utf8_lossy(&ran.stderr).into_owned()),
    }
}

// ---- What the lists say ----

#[derive(Default)]
struct All {
    programs: BTreeMap<String, Program>,
    calls: BTreeMap<String, Works>,
    notes: Vec<String>,
}
struct Program {
    /// The function of `facts::Program` that makes it, and what comes before its name there.
    made_by: String,
    only_on_arm64: bool,
    cases: BTreeMap<String, Case>,
}
struct Case {
    comment: Vec<String>,
    text: String,
    /// Each as a field of `Facts`, in its order.
    facts: BTreeMap<Fact, String>,
    /// What may it miss?
    misses: Vec<String>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fact {
    Due,
    Lacks,
    DoesWithout,
    Cpus,
    OtherwiseInAChild,
    OtherwiseOnArm64,
    TooSlowOnSoftArm64,
    Stumbles,
    After,
    MayNeverEnd,
    Unheard,
    NeedsNothing,
    MakesMillions,
}
impl Fact {
    fn field(self) -> &'static str {
        match self {
            Fact::Due => "due",
            Fact::Lacks => "lacks",
            Fact::DoesWithout => "does_without",
            Fact::Cpus => "cpus",
            Fact::OtherwiseInAChild => "otherwise_in_a_child",
            Fact::OtherwiseOnArm64 => "otherwise_on_arm64",
            Fact::TooSlowOnSoftArm64 => "too_slow_on_soft_arm64",
            Fact::Stumbles => "stumbles",
            Fact::After => "after",
            Fact::MayNeverEnd => "may_never_end",
            Fact::Unheard => "unheard",
            Fact::NeedsNothing => "needs_nothing",
            Fact::MakesMillions => "makes_millions",
        }
    }
}
struct Works {
    call: String,
    /// What it may do without memory, and why that is so.
    may: Option<(String, String)>,
}

impl All {
    fn program(&mut self, name: &str, made_by: &str) {
        let new = || Program {
            made_by: made_by.to_owned(),
            only_on_arm64: false,
            cases: BTreeMap::new(),
        };
        self.programs.entry(name.to_owned()).or_insert_with(new);
    }
    /// A list of programs: `linux("kill")`, `three("accessx")`, or a whole `Spec` of slice 1.
    fn specs(&mut self, list: &str, ours: &str) -> Result<()> {
        for entry in entries(list)? {
            let text = &entry.text;
            let name = quoted(text)?;
            let made_by = match text.split(['(', ' ']).next().unwrap_or_default() {
                "linux" | "Spec" => format!("{ours}("),
                "with_std" => "old(\"std\", ".to_owned(),
                "three" => "old(\"std-slice3\", ".to_owned(),
                "four" => "old(\"std-slice4\", ".to_owned(),
                "in_archive" => {
                    let archive = quoted_after(text, "Archive(");
                    let archive = archive.ok_or_else(|| format!("no archive in {text}"))?;
                    format!("old({archive:?}, ")
                }
                _ => return Err(format!("what program is {text}?")),
            };
            self.program(&name, &made_by)
        }
        Ok(())
    }
    /// A list of cases. Each belongs to a program that has been on a list before.
    fn cases(&mut self, list: &str) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in entries(list)? {
            let program = quoted_after(&entry.text, "Case::plain(");
            let program = program.ok_or_else(|| format!("whose case is {}?", entry.text))?;
            let name = quoted_after(&entry.text, "name:").unwrap_or_else(|| program.clone());
            let its = self.programs.get_mut(&program);
            let its = its.ok_or_else(|| format!("{name} runs {program}, and no list has that"))?;
            let is_about_several = |line: &String| ABOUT_SEVERAL.contains(&line.as_str());
            if wrong!(ACaseGetsLost) && !its.cases.is_empty() {
                continue;
            }
            let comment = match entry.own.iter().any(is_about_several) {
                true => Vec::new(),
                false => entry.own,
            };
            let case = Case {
                comment,
                text: entry.text,
                facts: BTreeMap::new(),
                misses: Vec::new(),
            };
            if its.cases.insert(name.clone(), case).is_some() {
                return Err(format!("{name} is on two lists of cases"));
            }
            names.push(name)
        }
        Ok(names)
    }
    fn case(&mut self, name: &str) -> Result<&mut Case> {
        let mut all = self.programs.values_mut();
        let its = all.find_map(|program| program.cases.get_mut(name));
        its.ok_or_else(|| format!("no list of cases has {name}"))
    }
    fn say(&mut self, case: &str, fact: Fact, what: String) -> Result<()> {
        let old = self.case(case)?.facts.insert(fact, what);
        match old {
            None => Ok(()),
            Some(old) => Err(format!("two lists say `{}` of {case}: {old}", fact.field())),
        }
    }

    fn programs(&mut self, tree: &mut Tree) -> Result<()> {
        let list = tree.replace(PROGRAMS, "pub const WRITTEN: ", WRITTEN)?;
        for entry in entries(&list)? {
            let call = entry.text.strip_prefix("Call::");
            let call = call.ok_or_else(|| format!("what call is {}?", entry.text))?;
            let works = Works {
                call: call.to_owned(),
                may: None,
            };
            self.calls.insert(snake(call), works);
        }
        let list = tree.replace(PROGRAMS, "pub const LINUX: ", LINUX)?;
        self.specs(&list, "of_slice_1")?;
        for entry in entries(&list)? {
            let name = quoted(&entry.text)?;
            let case = Entry {
                text: format!("Case::plain({name:?})"),
                ..entry
            };
            self.cases(&format!(" = [{}]", case.text))?;
        }
        let list = tree.redefine(PROGRAMS, "pub const CHILDREN: ", CHILDREN)?;
        self.specs(&list, "ours")?;
        let list = tree.replace(PROGRAMS, "pub const MANUALS: ", MANUALS)?;
        self.specs(&list, "manual")?;
        let list = tree.redefine(PROGRAMS, "pub const STD: ", STD)?;
        self.specs(&list, "nobody")?;
        tree.replace(PROGRAMS, "const fn with_std(", "")?;
        let list = tree.replace(PROGRAMS, "const ARM64_ONLY: ", ARM64_ONLY)?;
        let list = entries(&list)?;
        let cases = tree.redefine(PROGRAMS, "const SLICE_2: ", SLICE_2)?;
        self.cases(&cases)?;
        for entry in list {
            let name = quoted(&entry.text)?;
            let its = self.programs.get_mut(&name);
            its.ok_or_else(|| format!("no program is {name}"))?
                .only_on_arm64 = true
        }

        let list = tree.redefine(PROGRAMS, "const DOES_WITHOUT: ", DOES_WITHOUT)?;
        for entry in entries(&list)? {
            let (name, place, calls) = three(&entry.text)?;
            let why = "it opens `/proc` to see whether another process sleeps. Slice 3 writes `openat`, and takes this off. In a child it says that it has to be process 1, and ends";
            let why = self.reason(&entry, why, "`openat`: they are");
            let what = format!("Some(Without {{ place: {place}, calls: {calls}, why: {why:?} }})");
            self.say(&name, Fact::DoesWithout, what)?
        }
        let list = tree.replace(PROGRAMS, "pub const ON_ONE: ", ON_ONE)?;
        for entry in entries(&list)? {
            let why = "it looks in `/proc` whether another process sleeps, and carrick has none yet. With one CPU that one does as soon as this one runs, and with two only nearly always";
            self.say(
                &quoted(&entry.text)?,
                Fact::Cpus,
                format!("Cpus::One({why:?})"),
            )?
        }
        let list = tree.redefine(PROGRAMS, "const UNFINISHED: ", UNFINISHED)?;
        for entry in entries(&list)? {
            let (name, place) = two(&entry.text)?;
            let known = match name.as_str() {
                "waits" => {
                    "it asks `wait4` and `waitid` for the CPU time that a child has used, which comes with `getrusage` in slice 4"
                }
                "clones" => {
                    "it calls `clone` with flags that a fork doesn't use, and those come in slice 4"
                }
                _ => "",
            };
            let why = self.reason_of(&name, &entry, known, "nobody has written what it asks for");
            let what = format!("Some(Missing {{ place: {place}, why: {why:?} }})");
            self.say(&name, Fact::Lacks, what)?
        }
        let list = tree.redefine(
            PROGRAMS,
            "const OTHERWISE_IN_A_CHILD: ",
            OTHERWISE_IN_A_CHILD,
        )?;
        for entry in entries(&list)? {
            let name = quoted_after(&entry.text, "name:").ok_or("a case without a name")?;
            let name = name
                .strip_suffix("-in-a-child")
                .ok_or("a child with another name")?;
            let known = match name {
                "kills" | "kills-sigpipe" | "kills-abort" | "signals" => {
                    "a signal from inside its container ends any process but process 1"
                }
                "targets" | "strikes" | "packs" | "another" | "groups" | "regroup"
                | "regroup-ignored" | "wait4-last-signals" | "after_echild" => {
                    "it says that it has to be process 1, and does nothing else"
                }
                "orphans" | "subshell" | "inherits" | "storm" | "storm-exit-orphan"
                | "ends-orphan" => "only process 1 inherits orphans",
                "clones" => "process 1 can't have a sibling",
                "mailboxregs" | "pidnsroot" => "process 1 has no parent, and it asks for that",
                _ => "",
            };
            let general = "it asks for what only process 1 has";
            let why = self.reason_of(name, &entry, known, general);
            self.say(name, Fact::OtherwiseInAChild, format!("Some({why:?})"))?
        }
        Ok(())
    }

    fn early(&mut self, tree: &mut Tree) -> Result<()> {
        let list = tree.redefine(EARLY, "pub const CPUS_DIFFER: ", CPUS_DIFFER)?;
        let differ = entries(&list)?;
        let already = match tree.has(EARLY, "pub const RUN_ALREADY: ") {
            true => entries(&tree.redefine(EARLY, "pub const RUN_ALREADY: ", RUN_ALREADY)?)?,
            false => Vec::new(),
        };
        let through = tree.text(RUNS_THEM);
        *through = through.replace("in RUN_ALREADY {", "in RUN_ALREADY.iter() {");
        let already: Vec<String> = already
            .iter()
            .map(|entry| quoted(&entry.text))
            .collect::<Result<_>>()?;
        let list = tree.redefine(EARLY, "pub const SLICES: ", SLICES)?;
        for entry in entries(&list)? {
            let slice = entry.text.strip_prefix("SLICE_");
            let slice = slice.ok_or_else(|| format!("what slice is {}?", entry.text))?;
            let its = tree.replace(EARLY, &format!("const {}: ", entry.text), "")?;
            let open = its.find("= Early {").ok_or("a slice that isn't one")? + "= Early ".len();
            let fields: BTreeMap<String, String> = inside(&its[open..])?
                .into_iter()
                .map(|field| {
                    let (name, value) = field.text.split_once(':').ok_or("a field")?;
                    Ok((name.to_owned(), format!(" = {}", value.trim())))
                })
                .collect::<Result<_>>()?;
            let known = ["slice", "programs", "cases", "not_ready", "later"];
            if let Some(name) = fields.keys().find(|name| !known.contains(&name.as_str())) {
                return Err(format!(
                    "slice {slice} has a field `{name}`, and no file has a place for that"
                ));
            }
            let field = |name: &str| {
                let its = fields.get(name);
                its.ok_or_else(|| format!("slice {slice} has no {name}"))
            };
            self.specs(field("programs")?, "manual")?;
            let cases = self.cases(field("cases")?)?;
            if !entries(field("not_ready")?)?.is_empty() {
                return Err(format!("slice {slice} has programs that aren't ready"));
            }
            let mut waits = BTreeMap::new();
            for later in entries(field("later")?)? {
                let text = &later.text;
                let name = quoted(text)?;
                let (until, why) = if text.starts_with("with_an_owner(") {
                    let why = "LOCKS_WITH_AN_OWNER".to_owned();
                    ("Until::AProgramNeedsIt".to_owned(), why)
                } else {
                    let until = text.split_once("until:").ok_or("whoever waits, waits")?.1;
                    let until = until.split(",\n").next().unwrap_or_default().trim();
                    let why = quoted_after(text, "why:").ok_or("nobody waits without a reason")?;
                    (until.to_owned(), format!("{why:?}"))
                };
                waits.insert(name, (until, why));
            }
            for name in cases {
                let its = already.contains(&name);
                let due = match waits.remove(&name) {
                    Some(_) if its => return Err(format!("{name} waits, and runs already")),
                    Some((until, why)) => {
                        format!(
                            "Due::Later {{ slice: Slice({slice}), until: {until}, why: {why} }}"
                        )
                    }
                    None if its => format!("Due::AlreadyIn(Slice({slice}))"),
                    None => format!("Due::With(Slice({slice}))"),
                };
                self.say(&name, Fact::Due, due)?
            }
            if !waits.is_empty() {
                return Err(format!("no case of slice {slice}: {waits:?}"));
            }
        }
        for name in already {
            let due = self.case(&name)?.facts.get(&Fact::Due);
            if !due.is_some_and(|due| due.starts_with("Due::AlreadyIn")) {
                return Err(format!(
                    "{name} runs already, and is no case of a later slice"
                ));
            }
        }
        for helper in [
            "const fn three(",
            "const fn four(",
            "const fn with_an_owner(",
        ] {
            tree.replace(EARLY, helper, "")?;
        }
        tree.no_more(
            EARLY,
            "use crate::programs::{",
            &["Archive", "in_archive", "linux"],
        )?;
        for entry in differ {
            let name = quoted(&entry.text)?;
            let known = match name.as_str() {
                "rt_sigaction-traps" => {
                    "Linux tells what the CPU has found wrong, and each has its own way to say that. On arm64 a division by 0 is no mistake"
                }
                "clocks-older"
                | "epoll-old"
                | "getitimer-alarm"
                | "rt_sigsuspend-pause"
                | "select-old" => ONLY_X86,
                _ => "",
            };
            let why = self.reason_of(&name, &entry, known, "the CPUs differ");
            self.say(&name, Fact::OtherwiseOnArm64, format!("Some({why:?})"))?
        }
        Ok(())
    }

    fn stumble(&mut self, tree: &mut Tree) -> Result<()> {
        let list = tree.redefine(STUMBLE, "const NOT_HERE: ", NOT_HERE)?;
        for entry in entries(&list)? {
            let (name, why) = two(&entry.text)?;
            self.say(&name, Fact::Stumbles, format!("Stumbles::Nowhere({why})"))?
        }
        let list = tree.replace(STUMBLE, "const EVERYWHERE: ", EVERYWHERE)?;
        for entry in entries(&list)? {
            let name = match entry.text.as_str() {
                "AGAIN" => "again".to_owned(),
                text => quoted(text)?,
            };
            let known = match name.as_str() {
                "again" => {
                    "it goes on when a call says ENOMEM and when it loses a child, so it does what it always does"
                }
                "becomes" => {
                    "whatever `execve` wants for a small program, it wants here. What it wants besides for a larger one, `fresh` tries in part, and all of it at night"
                }
                _ => "",
            };
            let why = self.reason_of(&name, &entry, known, "each of its places counts");
            self.say(
                &name,
                Fact::Stumbles,
                format!("Stumbles::Everywhere({why:?})"),
            )?
        }
        let list = tree.replace(STUMBLE, "const AT_NIGHT: ", AT_NIGHT)?;
        for entry in entries(&list)? {
            let name = quoted(&entry.text)?;
            let known = match name.as_str() {
                "getrandom" => {
                    "it fills 32 MiB, and that was a quarter of the time of all programs"
                }
                _ => "",
            };
            let why = self.reason_of(&name, &entry, known, "one run of it takes seconds");
            self.say(&name, Fact::Stumbles, format!("Stumbles::AtNight({why:?})"))?
        }
        let list = tree.redefine(STUMBLE, "const ON_TWO: ", ON_TWO)?;
        for entry in entries(&list)? {
            let why = "one of its processes computes for ever. Without time slices, which come in slice 4, it would have the only CPU for itself";
            self.say(
                &quoted(&entry.text)?,
                Fact::Cpus,
                format!("Cpus::Two({why:?})"),
            )?
        }
        let list = tree.replace(STUMBLE, "const NEVER_END: ", NEVER_END)?;
        for entry in entries(&list)? {
            let name = quoted(&entry.text)?;
            let known = match name.as_str() {
                "init" | "thousand" | "orphans" | "orphans-crowd" | "another" => {
                    "it waits for a word from each child, and has the pipe's other end itself"
                }
                "costs-pipe" => {
                    "it waits for a byte from its child, and has the pipe's other end itself"
                }
                "pingpong" => {
                    "it writes to its child until the pipe is full, and has the pipe's other end itself"
                }
                "regroup" | "regroup-ignored" => "it waits until its child has a child of its own",
                "packs" | "targets" => {
                    "process 1 waits until everybody is there, and the last one says so"
                }
                "sleepers" => {
                    "process 1 reads what two writers write, and holds the writing end itself"
                }
                _ => "",
            };
            let why = self.reason_of(&name, &entry, known, "it waits for a child that has gone");
            self.say(&name, Fact::MayNeverEnd, format!("Some({why:?})"))?
        }
        let list = tree.replace(STUMBLE, "const NOT_YET: ", NOT_YET)?;
        for entry in entries(&list)? {
            let name = quoted(&entry.text)?;
            if !self.case(&name)?.facts.contains_key(&Fact::Lacks) {
                return Err(format!("{name} can't run yet, and lacks nothing"));
            }
        }
        let list = tree.redefine(STUMBLE, "const AFTER: ", AFTER)?;
        for entry in entries(&list)? {
            let (name, ends) = two(&entry.text)?;
            let known = after(&name, &entry.group);
            let why = self.reason_of(&name, &entry, known, "");
            if why.is_empty() {
                return Err(format!("AFTER doesn't say why {name} ends so"));
            }
            self.say(&name, Fact::After, format!("After::ends({ends}, {why:?})"))?
        }

        let ours = "    facts::{";
        if let Some(at) = tree.0[STUMBLE].find(ours) {
            // Only `AFTER` said how a program may crash.
            let text = tree.text(STUMBLE);
            let end = at + text[at..].find('}').ok_or("an import without an end")?;
            let names = text[at..end].replace(", faults", "");
            text.replace_range(at..end, &names)
        }

        let whole = tree.replace(STUMBLE, "fn without_memory(", WITHOUT_MEMORY)?;
        let open = whole
            .find("match call {")
            .ok_or("without_memory asks nobody")?;
        let arms = &whole[open + "match call ".len()..];
        for (comment, calls, may) in arms_of(arms)? {
            for call in calls {
                let name = snake(&call);
                let Some(works) = self.calls.get_mut(&name) else {
                    if may != "&[]" {
                        return Err(format!("{name} may do {may}, and does nothing yet"));
                    }
                    continue;
                };
                if may == "&[]" {
                    continue;
                }
                let known = without_memory(&name);
                let why = if known.is_empty() {
                    comment.trim_end_matches('.')
                } else {
                    known
                };
                if known.is_empty() {
                    self.notes.push(format!(
                        "calls/{name}.rs: word the reason for this one call"
                    ))
                }
                works.may = Some((may.clone(), why.to_owned()))
            }
        }
        Ok(())
    }

    fn refused(&mut self, tree: &mut Tree) -> Result<()> {
        let list = tree.redefine(REFUSED, "pub const UNHEARD: ", UNHEARD)?;
        for entry in entries(&list)? {
            if !entry.text.starts_with("until_5(") {
                return Err(format!("until when is {} unheard?", entry.text));
            }
            let what = "Some(NotYetHeard { until: Slice(5), why: SIGNALS })";
            self.say(&quoted(&entry.text)?, Fact::Unheard, what.to_owned())?
        }
        tree.replace(REFUSED, "const fn until_5(", "")?;
        let list = tree.redefine(REFUSED, "pub const NEED_NOTHING: ", NEED_NOTHING)?;
        for entry in entries(&list)? {
            let name = quoted(&entry.text)?;
            let known = match name.as_str() {
                "calls" => "Linux doesn't have the calls that it makes either",
                "fault" => "it makes no other",
                _ => "",
            };
            let why = self.reason_of(&name, &entry, known, "it makes no other");
            self.say(&name, Fact::NeedsNothing, format!("Some({why:?})"))?
        }
        let list = tree.redefine(REFUSED, "pub const MILLIONS: ", MILLIONS)?;
        for entry in entries(&list)? {
            let name = quoted(&entry.text)?;
            let known = match name.as_str() {
                "calls" => "one loop makes 25 million of them",
                "lines" => "one loop writes 4 million lines",
                _ => "",
            };
            let why = self.reason_of(&name, &entry, known, "its source is one loop with one call");
            self.say(&name, Fact::MakesMillions, format!("Some({why:?})"))?
        }

        // What libraries miss stays where it is. The others get a constant, for the facts of their cases.
        let place = item(&tree.0[REFUSED], "pub const EXCEPTIONS: ").ok_or("no EXCEPTIONS")?;
        let list = tree.0[REFUSED][place].to_owned();
        let (mut libraries, mut constants) = (String::new(), String::new());
        for entry in entries(&list)? {
            let text = &entry.text;
            if text.starts_with("libraries(") {
                let comment: String = entry.own.iter().map(|it| format!("// {it}\n")).collect();
                libraries += &format!("{comment}{text},\n");
                continue;
            }
            let name = quoted(text)?;
            let constant = name.to_uppercase();
            let whose = text.find("whose:").ok_or("whose is it?")?;
            let head = text[..whose].trim_end().replacen("Exception", "Miss", 1);
            constants += &format!("pub const {constant}: Miss = {head} }};\n");
            let cases = whose + text[whose..].find('[').ok_or("no cases")?;
            for case in inside(&text[cases..])? {
                let case = quoted(&case.text)?;
                self.case(&case)?.misses.push(constant.clone())
            }
        }
        let new = EXCEPTIONS
            .replace("LIST", &libraries)
            .replace("CONSTANTS", &constants);
        tree.replace(REFUSED, "pub const EXCEPTIONS: ", &new)?;
        Ok(())
    }

    fn others(&mut self, tree: &mut Tree) -> Result<()> {
        let list = tree.redefine(SOFT, "const TOO_SLOW: ", TOO_SLOW)?;
        for entry in entries(&list)? {
            let (name, why) = two(&entry.text)?;
            self.say(&name, Fact::TooSlowOnSoftArm64, format!("Some({why})"))?
        }
        let text = tree.text(NATIVE);
        // The list is in the comparison, or has a name just before that.
        let begin = "    assert_eq!(differ, ";
        let mut at = text.find(begin).ok_or("both CPUs say the same now")? + begin.len();
        if !text[at..].starts_with('[') {
            let name = text[at..].split(')').next().unwrap_or_default().to_owned();
            let named = format!("    let {name} = [");
            let list = text[..at]
                .rfind(&named)
                .ok_or_else(|| format!("what is {name}?"))?;
            text.replace_range(at..at + name.len(), "");
            let end = list + text[list..].find(";\n").ok_or("a list without an end")?;
            let its = text[list + named.len() - 1..end].to_owned();
            text.replace_range(list..end + 2, "");
            at = text.find(begin).expect("it was there") + begin.len();
            text.insert_str(at, &its)
        }
        let len = text[at..].find(']').ok_or("a list without an end")? + 1;
        let list = inside(&text[at..at + len])?;
        text.replace_range(at..at + len, "carrick_ladder::programs::cpus_differ()");
        for entry in list {
            let name = quoted(&entry.text)?;
            let known = match name.as_str() {
                "maps" => "only arm64 looks away from an address's top byte",
                "mappings" => {
                    "the lowest address that a program may map is 65536 on x86-64 and 32768 on arm64: `mmap_min_addr` in proc_sys_vm(5), as Debian and Ubuntu build it"
                }
                "null" => "`O_LARGEFILE` has another number on each",
                "clocks-older" => ONLY_X86,
                "descriptors" => {
                    "`O_LARGEFILE` has another number on each, and only x86-64 has `dup2` and `poll`"
                }
                _ => "",
            };
            let why = self.reason_of(&name, &entry, known, "the CPUs differ");
            self.say(&name, Fact::OtherwiseOnArm64, format!("Some({why:?})"))?
        }
        Ok(())
    }

    /// The reason that we know, unless the comment is about something else than what we know.
    fn reason(&mut self, entry: &Entry, known: &str, begins: &str) -> String {
        if entry.group.starts_with(begins) {
            return known.to_owned();
        }
        let name = quoted(&entry.text).unwrap_or_default();
        self.reason_of(&name, entry, "", known)
    }
    /// The reason that we know. If we don't, then what the list says, or what is so for all on it. Somebody should look at that.
    fn reason_of(&mut self, name: &str, entry: &Entry, known: &str, general: &str) -> String {
        if !known.is_empty() {
            return known.to_owned();
        }
        self.notes.push(format!(
            "{name}: word a reason of its own. The list said {:?}",
            entry.group
        ));
        let said = entry.group.trim_end_matches('.');
        if said.is_empty() {
            general.to_owned()
        } else {
            lower(said)
        }
    }

    fn write(&self, ladder: &Path) -> Result<()> {
        let mut files = Vec::new();
        let mut write = |file: String, text: String| {
            let file = ladder.join(file);
            let folder = file.parent().expect("it has one");
            let done = fs::create_dir_all(folder).and_then(|()| fs::write(&file, text));
            done.map_err(|why: io::Error| format!("{}: {why}", file.display()))?;
            files.push(file);
            Ok::<(), String>(())
        };
        for (name, program) in &self.programs {
            write(format!("programs/facts/{name}.rs"), program.text(name))?
        }
        for (name, works) in &self.calls {
            write(format!("calls/{name}.rs"), works.text())?
        }
        rustfmt(&files)
    }
}

impl Program {
    fn text(&self, name: &str) -> String {
        // The one without an argument comes first, by its shorter name.
        let cases: String = self.cases.values().map(Case::text).collect();
        let its = format!("Program::{}{name:?}, &[{cases}])", self.made_by);
        let its = if self.only_on_arm64 {
            let why = "it asks about registers that no other CPU has";
            format!("Program {{ only_on_arm64: Some({why:?}), ..{its} }}")
        } else {
            its
        };
        format!("use crate::facts::*;\n\npub const PROGRAM: Program = {its};\n")
    }
}
impl Case {
    fn text(&self) -> String {
        let comment: String = self
            .comment
            .iter()
            .map(|line| format!("// {line}\n"))
            .collect();
        let mut facts: String = self
            .facts
            .iter()
            .map(|(fact, what)| format!("{}: {what},\n", fact.field()))
            .collect();
        if !self.misses.is_empty() {
            facts += &format!("may_miss: &[{}],\n", self.misses.join(", "))
        }
        let its = format!("Facts::of({})", self.text);
        match facts.is_empty() {
            true => format!("\n{comment}{its},\n"),
            false => format!("\n{comment}Facts {{ {facts} ..{its} }},\n"),
        }
    }
}
impl Works {
    fn text(&self) -> String {
        let call = &self.call;
        let its = match &self.may {
            None => format!("Works::wants_none(Call::{call})"),
            Some((may, why)) => {
                format!("Works {{ call: Call::{call}, without_memory: {may}, why: {why:?} }}")
            }
        };
        format!("use crate::facts::*;\n\npub const CALL: Works = {its};\n")
    }
}

/// `RtSigaction` is `rt_sigaction`.
fn snake(call: &str) -> String {
    let mut name = String::new();
    for c in call.chars() {
        if c.is_ascii_uppercase() && !name.is_empty() {
            name.push('_')
        }
        name.push(c.to_ascii_lowercase())
    }
    name
}
fn lower(text: &str) -> String {
    let mut letters = text.chars();
    let first = letters.next().map(|first| first.to_ascii_lowercase());
    first.into_iter().chain(letters).collect()
}
/// `("name", what)`
fn two(text: &str) -> Result<(String, String)> {
    let parts = inside(text)?;
    match &parts[..] {
        [name, what] => Ok((quoted(&name.text)?, what.text.clone())),
        _ => Err(format!("not two things: {text}")),
    }
}
fn three(text: &str) -> Result<(String, String, String)> {
    let parts = inside(text)?;
    match &parts[..] {
        [name, place, what] => Ok((quoted(&name.text)?, place.text.clone(), what.text.clone())),
        _ => Err(format!("not three things: {text}")),
    }
}
/// The arms of a `match`: a comment, the calls, and what they may do.
fn arms_of(text: &str) -> Result<Vec<(String, Vec<String>, String)>> {
    let mut arms = Vec::new();
    let mut comment = String::new();
    let mut at = 1;
    let mut lines = Vec::new();
    while at < text.len() {
        let rest = &text[at..];
        if rest.starts_with("//") {
            let behind = skip(text, at).unwrap_or(text.len());
            lines.push(text[at + 2..behind].trim().to_owned());
            at = behind;
            continue;
        }
        let c = rest.chars().next().ok_or("text that ends in a letter")?;
        if c == '}' {
            return Ok(arms);
        }
        if c.is_whitespace() || c == ',' {
            at += c.len_utf8();
            continue;
        }
        let arrow = rest.find("=>").ok_or_else(|| format!("no arm: {rest}"))?;
        let calls = rest[..arrow].split('|').map(str::trim);
        let calls: Vec<String> = calls
            .filter_map(|call| call.strip_prefix("Call::"))
            .filter(|call| !call.contains('('))
            .map(str::to_owned)
            .collect();
        let what = at + arrow + 2;
        let open = what + text[what..].find("&[").ok_or("an arm without a list")?;
        let close = open + text[open..].find(']').ok_or("a list without an end")? + 1;
        if !text[what..open]
            .trim()
            .trim_start_matches('{')
            .trim()
            .is_empty()
        {
            return Err(format!("what does this arm do? {}", &text[what..close]));
        }
        if !lines.is_empty() {
            comment = std::mem::take(&mut lines).join(" ")
        }
        arms.push((comment.clone(), calls, text[open..close].to_owned()));
        let in_braces = text[what..open].contains('{');
        at = close;
        if in_braces {
            at += text[at..].find('}').ok_or("a block without an end")? + 1
        }
    }
    Err("a match without an end".to_owned())
}

// ---- What the comments become, now that each is about one ----

const ONLY_X86: &str = "it asks for calls that only x86-64 has";
/// These head a part of `SLICE_2`, and say nothing about the case behind them.
const ABOUT_SEVERAL: [&str; 6] = [
    "What the manuals leave open.",
    "What a round of these costs, `tests/children.rs` counts.",
    "What the manuals promise: `MANUALS`.",
    "From here on the old carrick's.",
    "Written anew from the manual pages.",
    "`against-docker` times `forks`, `pingpong` and `rewrite`. There they do far more: `programs::TIMED`.",
];

fn after(name: &str, group: &str) -> &'static str {
    if let "deepstack" | "exitfork" | "maps" | "orders" | "pages" = name {
        return "it ends with 1 if it doesn't get what it needs for its questions, and goes on after any other answer";
    }
    let says = "They say how each child has ended, and go on. With an argument the last thing is always 5.";
    match group {
        "They say what each call has answered, and go on." => {
            "it says what each call has answered, and goes on"
        }
        "Its children say how each of their steps has gone, and 2 is for one that should have gone well." => {
            "its children say how each of their steps has gone, and 2 is for one that should have gone well"
        }
        "These want a word from each child. If one is lost after that, they go on to their end." => {
            "it wants a word from each child. If one is lost after that, it goes on to its end"
        }
        "Before they have any children, these two try a pipe, and 92 says that it had no room for a byte." => {
            "before it has any children, it tries a pipe, and 92 says that this had no room for a byte"
        }
        "They also write to what `brk` should have given them." => {
            "it says what each call has answered, and also writes to what `brk` should have given it"
        }
        "They have a code of their own for `mmap` and `munmap`." => {
            "it has a code of its own for `mmap` and `munmap`"
        }
        "They want `munmap` to work, and else they panic." => {
            "it wants `munmap` to work, and else it panics"
        }
        "They ask what `dup`, a child or a call for memory does, and that is one of the answers." => {
            "it asks what `dup`, a child or a call for memory does, and that is one of the answers"
        }
        "Nobody asks how each of its many children has ended." => {
            "nobody asks how each of its many children has ended"
        }
        "It counts those that have ended as they should." => {
            "it counts the children that have ended as they should"
        }
        "Whoever has lost a child or a call here may be a child itself, and then process 1 only counts or says so." => {
            "whoever has lost a child or a call here may be a child itself, and then process 1 only counts or says so"
        }
        "They say how each child has ended, or what a call has answered, and go on." => {
            "it says how each child has ended, or what a call has answered, and goes on"
        }
        group if group == says && name.contains('-') => {
            "it says how each child has ended, and goes on. With an argument the last thing is always 5"
        }
        group if group == says => "it says how each child has ended, and goes on",
        "It says how its child has ended, and then does the same." => {
            "it says how its child has ended, and then does the same"
        }
        "It goes on without a number for a file. Behind its `execve` is an instruction that no CPU has: signal 4 on x86-64, and 5 on arm64." => {
            "it goes on without a number for a file. Behind its `execve` is an instruction that no CPU has: signal 4 on x86-64, and 5 on arm64"
        }
        "A code for each thing that can go wrong: no number for a file, and no new program." => {
            "it has a code for each thing that can go wrong: no number for a file, and no new program"
        }
        _ => "",
    }
}
fn without_memory(call: &str) -> &'static str {
    match call {
        "clone" | "fork" => "ENOMEM is in clone(2) and fork(2)",
        "execve" => "ENOMEM is in execve(2)",
        "poll" | "ppoll" => "ENOMEM is in poll(2)",
        "dup" | "dup2" | "dup3" => {
            "ENOMEM is in dup(2). It gets the memory first, and then the program's own mistakes come before a lack of it. So a call that fails anyway, or that copies a number over itself, says what it always says"
        }
        "fcntl" | "pipe" | "pipe2" => {
            "its manual doesn't have ENOMEM, but a new number takes the same memory as for `dup`. It gets that first, and then the program's own mistakes come before a lack of it. So a call that fails anyway says what it always says"
        }
        "write" => {
            "write(2) leaves it open what else can go wrong, and a pipe may have no page for the bytes. If some are in the pipe already, the answer is how many"
        }
        "writev" => {
            "write(2) leaves it open what else can go wrong. A pipe has no page for the bytes, or there is no room for the list. If some bytes are in the pipe already, the answer is how many"
        }
        "readv" => {
            "read(2) leaves it open what else can go wrong. It needs room for its list before it reads anything, so it has read nothing"
        }
        "mmap" | "munmap" | "mprotect" => {
            "ENOMEM is in its manual, for a mapping more than there may be"
        }
        "brk" => {
            "brk(2): Linux always answers where the heap ends. Without memory that's where it ended before"
        }
        "open" | "openat" => {
            "ENOMEM is in open(2). It wants a place for the path first, and for each link, and then one for its number and for the file"
        }
        "chdir" => "ENOMEM is in chdir(2). It wants a place for the path first, and for each link",
        "getcwd" => "ENOMEM is in getcwd(3). It wants a place for the path first",
        "readlink" | "readlinkat" => {
            "ENOMEM is in readlink(2). It wants a place for the path first, and for each link"
        }
        "mremap" => {
            "ENOMEM is in mremap(2). Once all is ready for a move, only page tables can be missing, and those come with the next touch"
        }
        "madvise" => "madvise(2) calls it EAGAIN",
        _ => "",
    }
}

// ---- What the lists become ----

const WRITTEN: &str = "\
/// Linux's calls that do something: each has a file in `calls`. `tests/linux.rs` and `tests/features.rs` ask a running kernel for
/// all the others, the second one without a real machine, and `docs/linux.md` has a line for each of these.
pub static WRITTEN: LazyLock<Vec<Call>> =
    LazyLock::new(|| facts::calls().map(|works| works.call).collect());";
const LINUX: &str = "\
/// Slice 1's own.
pub static LINUX: LazyLock<Vec<Spec>> = LazyLock::new(|| facts::due(facts::Origin::SliceOne));";
const CHILDREN: &str =
    "pub static CHILDREN: LazyLock<Vec<Spec>> = LazyLock::new(|| facts::due(facts::Origin::Ours));";
const MANUALS: &str = "\
/// Written from the manual pages alone: one for each call or family of calls, and named after it. Each asks its call what the page
/// promises, and what real Linux says where the page leaves something open. Those for calls of a later slice are in [`early`] until
/// it begins. [`facts`] says how to add one.
///
/// What they say doesn't depend on who runs them as the first process of a container. Elsewhere `getppid` could say something else
/// in two lines: if its own parent ends meanwhile, or if it runs in a process that asks for orphans.
pub static MANUALS: LazyLock<Vec<Spec>> = LazyLock::new(|| facts::due(facts::Origin::Manual));";
const STD: &str =
    "pub static STD: LazyLock<Vec<Spec>> = LazyLock::new(|| facts::due(facts::Origin::Old));";
const ARM64_ONLY: &str = "\
/// No other CPU has what these ask for.
static ARM64_ONLY: LazyLock<Vec<&str>> = LazyLock::new(|| {
    let its = facts::programs().filter(|program| program.only_on_arm64.is_some());
    its.map(|program| program.spec.name).collect()
});";
const SLICE_2: &str = "\
static SLICE_2: LazyLock<Vec<Case>> = LazyLock::new(|| {
    let its = facts::programs().filter(|program| program.origin != facts::Origin::SliceOne);
    let due = its.flat_map(|program| program.cases).filter(|facts| facts.is_due());
    due.map(|facts| facts.case).collect()
});";
const DOES_WITHOUT: &str = "\
static DOES_WITHOUT: LazyLock<Vec<(&str, Lacks, u64)>> = LazyLock::new(|| {
    let without = facts::each(|facts| facts.does_without);
    without.into_iter().map(|(name, its)| (name, its.place, its.calls)).collect()
});";
const ON_ONE: &str = "\
/// Those whose machine may have only one CPU.
pub static ON_ONE: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|its| matches!(its.cpus, facts::Cpus::One(_))));";
const UNFINISHED: &str = "\
static UNFINISHED: LazyLock<Vec<(&str, Lacks)>> =
    LazyLock::new(|| facts::each(|facts| facts.lacks.map(|its| its.place)));
/// The cases that must pass and to which real Linux says something else on arm64.
pub fn cpus_differ() -> Vec<&'static str> {
    facts::names(|facts| facts.is_due() && facts.otherwise_on_arm64.is_some())
}";
const OTHERWISE_IN_A_CHILD: &str = "\
static OTHERWISE_IN_A_CHILD: LazyLock<Vec<Case>> = LazyLock::new(|| {
    let its = facts::cases().filter(|facts| facts.otherwise_in_a_child.is_some());
    let in_a_child = its.map(|facts| Case {
        name: format!(\"{}-in-a-child\", facts.case.name).leak(),
        brings: &[],
        ..facts.case.in_a_child()
    });
    in_a_child.collect()
});";
const CPUS_DIFFER: &str = "\
pub static CPUS_DIFFER: LazyLock<Vec<&str>> = LazyLock::new(|| {
    let of = |slice: &Early| facts::names(|its| {
        its.otherwise_on_arm64.is_some() && its.due.slice() == Some(facts::Slice(slice.slice))
    });
    SLICES.iter().flat_map(of).collect()
});";
const RUN_ALREADY: &str = "\
pub static RUN_ALREADY: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|its| matches!(its.due, facts::Due::AlreadyIn(_))));";
const SLICES: &str = "\
///
/// Slice 4 also counts how much CPU time a process has used. Then `prlimit64` has to hold a limit on that. Until then such a limit is
/// refused if somebody could reach it, so `prlimit64-each` sets one that nobody can. Ask real Linux about one that is reached.
pub static SLICES: LazyLock<[Early; 3]> = LazyLock::new(|| [3, 4, 5].map(Early::from_the_facts));";
const NOT_HERE: &str = "\
static NOT_HERE: LazyLock<Vec<(&str, &str)>> = LazyLock::new(|| {
    facts::each(|facts| match facts.stumbles {
        facts::Stumbles::Nowhere(why) => Some(why),
        facts::Stumbles::AsTimeAllows
        | facts::Stumbles::Everywhere(_)
        | facts::Stumbles::AtNight(_) => None,
    })
});";
const EVERYWHERE: &str = "\
/// They stumble at each of their places, however long the others take.
static EVERYWHERE: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|its| matches!(its.stumbles, facts::Stumbles::Everywhere(_))));";
const AT_NIGHT: &str = "\
/// One run of these takes seconds, so they stumble only if there is time for more than in a pull request: [`times`].
static AT_NIGHT: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|its| matches!(its.stumbles, facts::Stumbles::AtNight(_))));";
const ON_TWO: &str = "\
static ON_TWO: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|its| matches!(its.cpus, facts::Cpus::Two(_))));";
const NEVER_END: &str = "\
/// If these lose a child, or a call of a child has no memory, they may wait for ever, and on Linux too. So the test ends them then.
static NEVER_END: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|facts| facts.may_never_end.is_some()));";
const NOT_YET: &str = "\
/// Those that carrick can't run yet. Whoever builds what they lack takes that out of their facts.
static NOT_YET: LazyLock<Vec<&str>> = LazyLock::new(|| unfinished(host(), Form::First).collect());";
const AFTER: &str = "\
static AFTER: LazyLock<Vec<(&str, &[End])>> =
    LazyLock::new(|| facts::each(|facts| facts.after.map(|after| after.ends)));";
const WITHOUT_MEMORY: &str = "\
/// What this call may do if there is no memory for one thing that it wants. If a page of its program is missing, the program
/// ends, whichever call that is.
fn without_memory(call: Call) -> &'static [Came] {
    let its = facts::calls().find(|works| works.call == call);
    its.map_or(&[], |works| works.without_memory)
}";
const UNHEARD: &str = "\
pub static UNHEARD: LazyLock<Vec<Unheard>> = LazyLock::new(|| {
    let unheard = facts::each(|facts| facts.unheard);
    let unheard = unheard.into_iter();
    unheard.map(|(case, its)| Unheard { case, until: its.until.0 }).collect()
});";
const NEED_NOTHING: &str = "\
pub static NEED_NOTHING: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|facts| facts.needs_nothing.is_some()));";
const MILLIONS: &str = "\
pub static MILLIONS: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|facts| facts.makes_millions.is_some()));";
const EXCEPTIONS: &str = "\
/// Every other call that a program makes is there because the program asks something. Those of single cases are in their facts.
pub static EXCEPTIONS: LazyLock<Vec<Exception>> =
    LazyLock::new(|| [LIBRARIES, &facts::exceptions()].concat());
const LIBRARIES: &[Exception] = &[
LIST];
// For the facts of cases. One that only a single program needs can be in its file.
CONSTANTS";
const TOO_SLOW: &str = "\
static TOO_SLOW: LazyLock<Vec<(&str, &str)>> =
    LazyLock::new(|| facts::each(|facts| facts.too_slow_on_soft_arm64));";

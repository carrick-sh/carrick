//! Which tests there are, and which build has each of them. A compiler says that for one build, and the sources for all. So a
//! machine with Linux can say what a Mac will miss.
//!
//! This reads text as `rustfmt` leaves it. It doesn't see a test that a macro makes.
use crate::soft_arm64::NO_MACHINE;
use carrick_wire::{Beside, Planted, wrong};
use std::{
    collections::BTreeSet,
    env, fs, io, mem,
    path::{Component, Path, PathBuf},
};

/// A build of our tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Build {
    pub os: &'static str,
    pub arch: &'static str,
    /// It can make our planted mistakes.
    pub planted: bool,
    /// It has `debug_assertions`, as every build of the tests has but one with `--release`.
    pub checked: bool,
    /// Miri runs it.
    pub miri: bool,
}
impl Build {
    pub const KVM: Build = Build::ordinary("linux", "x86_64");
    pub const MAC: Build = Build::ordinary("macos", "aarch64");
    /// Where our own arm64 CPU is the only one.
    pub const ARM_LINUX: Build = Build::ordinary("linux", "aarch64");
    pub const MIRI: Build = Build {
        miri: true,
        ..Build::KVM
    };

    const fn ordinary(os: &'static str, arch: &'static str) -> Build {
        Build {
            os,
            arch,
            planted: false,
            checked: true,
            miri: false,
        }
    }
    const fn released(self) -> Build {
        Build {
            checked: false,
            ..self
        }
    }
    const fn with_mistakes(self) -> Build {
        Build {
            planted: true,
            ..self
        }
    }
}

/// What stands between this and the parenthesis that belongs to the one before it.
pub fn inside(text: &str) -> &str {
    let mut open = 1;
    let end = text.find(|c| {
        open += i32::from(c == '(') - i32::from(c == ')');
        open == 0
    });
    &text[..end.unwrap_or(text.len())]
}
/// Splits at the commas that are in no parenthesis.
pub fn parts(text: &str) -> Vec<&str> {
    let mut open = 0;
    let parts = text.split(|c| {
        open += i32::from(c == '(') - i32::from(c == ')');
        c == ',' && open == 0
    });
    parts.map(str::trim).filter(|it| !it.is_empty()).collect()
}
/// Does the condition of a `cfg` hold in that build of the tests? One that it doesn't know stops it.
pub fn holds(what: &str, on: Build) -> bool {
    let within = |name: &str| {
        Some(inside(
            what.strip_prefix(name)?.trim_start().strip_prefix('(')?,
        ))
    };
    if let Some(all) = within("all") {
        return parts(all).into_iter().all(|it| holds(it, on));
    }
    if let Some(any) = within("any") {
        return parts(any).into_iter().any(|it| holds(it, on));
    }
    if let Some(not) = within("not") {
        return !holds(not.trim(), on);
    }
    match what
        .split_once('=')
        .map(|(key, value)| (key.trim(), value.trim()))
    {
        Some(("target_os", value)) => value.trim_matches('"') == on.os,
        Some(("target_arch", value)) => value.trim_matches('"') == on.arch,
        // No run of the tests turns one on.
        Some(("feature", _)) => false,
        _ => match what {
            "unix" | "test" => true,
            "carrick_planted" => on.planted,
            "debug_assertions" => on.checked,
            "miri" => on.miri,
            _ => panic!("where does this hold? Add it to `holds`: {what}"),
        },
    }
}

/// A test, as its source has it.
#[derive(Debug)]
pub struct Test {
    /// As the lists of mistakes say it: `package test::path`.
    pub name: String,
    /// Its file and line.
    pub at: String,
    pub of: Program,
    /// It's there if all of these hold.
    there: Vec<String>,
    /// It's ignored if one of these does.
    ignored: Vec<Ignore>,
    /// Its function, without comments. So two of them can be compared.
    pub code: String,
    /// Why no planted mistake names it, if a line above it says so: `/// No mistake: ` and the reason.
    pub no_mistake: Option<String>,
}
/// The program that cargo builds a test into, with those beside it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Program {
    /// `cargo test --lib` runs it.
    Library,
    /// It's in `src/main.rs` or in `src/bin`.
    Binary,
    /// `tests/stumble.rs` is `stumble`, with all its modules.
    Tests(String),
}
impl Program {
    /// Is it called that in `scripts/miri.list`?
    pub fn is(&self, name: &str) -> bool {
        match self {
            Program::Library => name == "lib",
            Program::Binary => false,
            Program::Tests(its) => its == name,
        }
    }
}
/// What tells cargo to start the programs that have this test, and none beside them. Miri takes most of a second for each, and
/// carrick-ladder has dozens.
pub fn only_with(tests: &[Test], name: &str) -> Vec<String> {
    let mut only: Vec<String> = Vec::new();
    for test in tests.iter().filter(|test| test.name == name) {
        let its = match &test.of {
            _ if wrong!(EveryProgramStarts) => "--tests".to_owned(),
            Program::Library => "--lib".to_owned(),
            Program::Binary => "--bins".to_owned(),
            Program::Tests(name) => format!("--test={name}"),
        };
        if !only.contains(&its) {
            only.push(its)
        }
    }
    only
}
/// Why a test is ignored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ignore {
    /// Where that is so.
    when: String,
    /// The reason beside it, if somebody wrote one.
    pub why: Option<String>,
}
impl Ignore {
    /// `ignore = "a reason"`, or only `ignore`.
    fn new(when: &str, said: &str) -> Ignore {
        let why = said.split_once('=').map(|(_, why)| why.trim());
        let why = why.map(|why| why.trim_matches('"').to_owned());
        Ignore {
            when: when.to_owned(),
            why: why.filter(|why| !why.is_empty()),
        }
    }
}
impl Test {
    /// Has this build such a test?
    pub fn is_there(&self, on: Build) -> bool {
        self.there.iter().all(|it| holds(it, on))
    }
    pub fn runs(&self, on: Build) -> bool {
        self.is_there(on) && (self.ignored_on(on).is_none() || wrong!(AnIgnoredTestRuns))
    }
    /// Why this build has it and doesn't run it.
    pub fn ignored_on(&self, on: Build) -> Option<&Ignore> {
        let mut its = self.ignored.iter().filter(|it| holds(&it.when, on));
        its.next().filter(|_| self.is_there(on))
    }
    /// Only a build with planted mistakes runs it.
    pub fn needs_mistakes(&self) -> bool {
        ALL.into_iter()
            .flat_map(|on| [on, on.released()])
            .any(|on| self.runs(on.with_mistakes()) && !self.runs(on))
    }
    /// Does a build with planted mistakes run it on this machine?
    pub fn runs_here(&self) -> bool {
        self.runs(Build::ordinary(env::consts::OS, env::consts::ARCH).with_mistakes())
    }
    /// Has any build of ours it, and runs it?
    pub fn runs_somewhere(&self) -> bool {
        let builds = ALL.into_iter().flat_map(|on| [on, on.released()]);
        let mut builds = builds.flat_map(|on| [on, on.with_mistakes()]);
        builds.any(|on| self.runs(on))
    }
    /// Without its package.
    pub fn path(&self) -> &str {
        self.name.split_once(' ').map_or("", |(_, path)| path)
    }
}

/// What stands before an item.
#[derive(Default)]
struct Attributes {
    is_test: bool,
    there: Vec<String>,
    ignored: Vec<Ignore>,
    path: Option<String>,
    no_mistake: Option<String>,
}
impl Attributes {
    fn take_comment(&mut self, comment: &str) {
        if let Some(why) = comment.strip_prefix("/// No mistake: ") {
            self.no_mistake = Some(why.trim().to_owned()).filter(|why| !why.is_empty())
        }
    }
    fn take(&mut self, attribute: &str) {
        let within = |name| Some(inside(attribute.strip_prefix(name)?));
        if attribute == "test" {
            self.is_test = true
        } else if let Some(condition) = within("cfg(") {
            self.there
                .push(condition.trim().trim_end_matches(',').into())
        } else if let Some(condition) = within("cfg_attr(") {
            if let [condition, then @ ..] = &parts(condition)[..]
                && let Some(said) = then.iter().find(|it| it.starts_with("ignore"))
            {
                self.ignored.push(Ignore::new(condition, said))
            }
        } else if attribute.starts_with("ignore") {
            // That always holds.
            self.ignored.push(Ignore::new("all()", attribute))
        } else if let Some(path) = attribute.strip_prefix("path = ") {
            self.path = Some(path.trim_matches('"').into())
        }
    }
}
/// A module, while it is read.
struct Module {
    /// How far its closing brace is from the left, unless it is a whole file.
    indent: Option<usize>,
    /// `a::b::`
    path: String,
    of: Program,
    /// Where the files of its own modules are.
    folder: PathBuf,
    /// Its file belongs to somebody else, who says `#[path = ..]` here.
    is_borrowed: bool,
    there: Vec<String>,
}

/// All tests of our packages, below the root of the repository.
///
/// # Errors
/// If a file can't be read, or a module's isn't there.
pub fn tests_in(root: &Path) -> io::Result<Vec<Test>> {
    let mut all = Vec::new();
    for folder in ["crates", "third_party"] {
        for package in entries(&root.join(folder))? {
            let Some(name) = package.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let mut files = vec![
                (package.join("src/lib.rs"), Program::Library),
                (package.join("src/main.rs"), Program::Binary),
            ];
            let binaries = entries(&package.join("src/bin"))?.into_iter();
            files.extend(binaries.map(|file| (file, Program::Binary)));
            for test in entries(&package.join("tests"))? {
                let Some(name) = test.file_stem().and_then(|name| name.to_str()) else {
                    continue;
                };
                let of = Program::Tests(name.to_owned());
                files.push((test.join("main.rs"), of.clone()));
                files.push((test, of))
            }
            for (file, of) in files {
                if file.is_file() && file.extension().is_some_and(|it| it == "rs") {
                    let folder = file.parent().unwrap_or(root).to_owned();
                    let whole = Module {
                        indent: None,
                        path: String::new(),
                        of,
                        folder,
                        is_borrowed: false,
                        there: Vec::new(),
                    };
                    read(root, name, &file, whole, &mut all)?
                }
            }
        }
    }
    Ok(all)
}
/// Each file of a package's tests by its name, and its text with that of its modules, also of those that it shares with others.
/// `package` is where the package is.
///
/// # Errors
/// If a file can't be read.
pub fn files_of_tests(package: &Path) -> io::Result<Vec<(String, String)>> {
    let mut all = Vec::new();
    for path in entries(&package.join("tests"))? {
        // Cargo takes `name.rs` for a file of tests, and `name/main.rs` too.
        let is_folder = path.join("main.rs").exists();
        if !is_folder && path.extension().is_none_or(|it| it != "rs") {
            continue;
        }
        let Some(name) = path.file_stem().and_then(|name| name.to_str()) else {
            continue;
        };
        let mut text = String::new();
        if !is_folder {
            text += &fs::read_to_string(&path)?
        }
        text += &text_below(&path.with_extension(""))?;
        let shared = text.split("\nmod ").skip(1);
        let shared = shared.filter_map(|it| Some(it.split_once(';')?.0));
        let shared = shared.map(|module| path.with_file_name(module).join("mod.rs"));
        let shared: Vec<_> = shared.filter(|file| file.exists()).collect();
        for file in shared {
            if !wrong!(ASharedModuleIsNobodys) {
                text += &fs::read_to_string(file)?
            }
        }
        all.push((name.to_owned(), text))
    }
    Ok(all)
}
/// The text of all files in this folder, and in those in it.
pub(crate) fn text_below(folder: &Path) -> io::Result<String> {
    let mut text = String::new();
    for path in entries(folder)? {
        text += &if path.is_dir() {
            text_below(&path)?
        } else {
            fs::read_to_string(&path)?
        }
    }
    Ok(text)
}
/// What is in this folder, if there is one. Always in the same order.
pub(crate) fn entries(folder: &Path) -> io::Result<Vec<PathBuf>> {
    if !folder.is_dir() {
        return Ok(Vec::new());
    }
    let at_folder =
        |why: io::Error| io::Error::new(why.kind(), format!("{}: {why}", folder.display()));
    let all = fs::read_dir(folder)
        .map_err(at_folder)?
        .map(|entry| Ok(entry.map_err(at_folder)?.path()));
    let mut all = all.collect::<io::Result<Vec<_>>>()?;
    all.sort();
    Ok(all)
}
/// The tests of this file, which is that module, and of the modules in it.
fn read(
    root: &Path,
    package: &str,
    file: &Path,
    whole: Module,
    all: &mut Vec<Test>,
) -> io::Result<()> {
    let text = fs::read_to_string(file)
        .map_err(|why| io::Error::new(why.kind(), format!("{}: {why}", file.display())))?;
    let within = begin_within_words(&text);
    let mut lines = (text.lines().zip(1..))
        .zip(&within)
        .filter(|(_, within)| !**within || wrong!(WordsAreCode))
        .map(|(line, _)| line);
    let (mut now, mut around) = (whole, Vec::new());
    let mut attributes = Attributes::default();
    while let Some((line, number)) = lines.next() {
        let mut code = line.trim().to_owned();
        let indent = line.len() - line.trim_start().len();
        if code.is_empty() || code.starts_with("//") {
            attributes.take_comment(&code);
            continue;
        }
        if code == "}" && now.indent == Some(indent) {
            now = around.pop().unwrap_or(now);
            continue;
        }
        while code.starts_with("#[") || code.starts_with("#![") {
            let end = loop {
                if let Some(end) = end_of_attribute(&code) {
                    break end;
                }
                let Some((more, _)) = lines.next() else {
                    break code.len();
                };
                code += more.trim()
            };
            let rest = code.get(end + 1..).unwrap_or("").trim().to_owned();
            code.truncate(end);
            if let Some(attribute) = code.strip_prefix("#[") {
                attributes.take(attribute)
            } else if let Some(attribute) = code.strip_prefix("#![") {
                let mut its = Attributes::default();
                its.take(attribute);
                if !wrong!(AWholeFileIsEverywhere) {
                    now.there.append(&mut its.there)
                }
            }
            code = rest
        }
        if code.is_empty() || code.starts_with("//") {
            continue;
        }
        let Attributes {
            is_test,
            there: mut its,
            ignored,
            path,
            no_mistake,
        } = mem::take(&mut attributes);
        let item = match without_visibility(&code) {
            // It's in `carrick-guest-linux`, and leaves them out where `carrick-kernel` borrows the file.
            "tests_beside!();" if !now.is_borrowed => "mod tests;",
            item => item,
        };
        if item.starts_with("macro_rules!") {
            // What is in there is nobody's module.
            let end = |line: &str| line.trim() == "}" && line.len() == indent + 1;
            let _ = lines.by_ref().find(|(line, _)| end(line));
            continue;
        }
        let mut there = now.there.clone();
        there.append(&mut its);
        if let Some(name) = item.strip_prefix("mod ") {
            let name = name.trim_end_matches([';', '{', '}', ' ']);
            let mut module = Module {
                indent: Some(indent),
                path: match wrong!(AModuleHasNoName) {
                    true => now.path.clone(),
                    false => format!("{}{name}::", now.path),
                },
                of: now.of.clone(),
                folder: now.folder.join(name),
                is_borrowed: now.is_borrowed || path.is_some(),
                there,
            };
            if item.ends_with('{') {
                around.push(mem::replace(&mut now, module))
            } else if item.ends_with(';') {
                module.indent = None;
                let beside = file.parent().unwrap_or(root);
                let own = module.folder.join("mod.rs");
                let file = if let Some(path) = path {
                    let file = beside.join(path);
                    module.folder = file.parent().unwrap_or(root).to_owned();
                    file
                } else if own.is_file() {
                    own
                } else {
                    module.folder.with_extension("rs")
                };
                read(root, package, &file, module, all)?
            }
        } else if is_test && let Some((_, name)) = item.split_once("fn ") {
            let name = name.split(['(', '<']).next().unwrap_or(name);
            let file = file.strip_prefix(root).unwrap_or(file);
            let file = match wrong!(ABorrowedFileHasAnotherName) {
                true => file.to_owned(),
                false => without_dots(file),
            };
            all.push(Test {
                name: format!("{package} {}{name}", now.path),
                at: format!("{}:{number}", file.display()),
                of: now.of.clone(),
                there,
                ignored,
                code: function(&text, &within, number),
                no_mistake,
            })
        }
    }
    Ok(())
}
/// The function that begins in this line, the first one being 1, without its comments. rustfmt has put its last brace below its first word.
fn function(text: &str, within: &[bool], number: usize) -> String {
    let mut code = String::new();
    let mut end = None;
    for (line, within) in text.lines().zip(within).skip(number - 1) {
        if *within {
            code += line;
            code.push('\n');
            continue;
        }
        let its = line.trim();
        let left = line.len() - line.trim_start().len();
        let end = *end.get_or_insert(left);
        if !its.starts_with("//") {
            code += its;
            code.push('\n')
        }
        if left == end && its.ends_with('}') {
            break;
        }
    }
    code
}
/// Which lines begin within a string that began further up. Such a string can hold a whole source file, and that isn't ours.
fn begin_within_words(text: &str) -> Vec<bool> {
    /// What ends the string that we are in: a quote and so many `#`. A plain one has none, and a backslash hides its next character.
    enum Now {
        Code,
        Plain,
        Raw(String),
    }
    let mut now = Now::Code;
    let mut all = Vec::new();
    for line in text.lines() {
        all.push(!matches!(now, Now::Code));
        let mut rest = line;
        loop {
            let after = |at: usize| rest.get(at..).unwrap_or("");
            (now, rest) = match now {
                Now::Code => {
                    let Some(at) = rest.find(['"', '\'', '/']) else {
                        now = Now::Code;
                        break;
                    };
                    let (before, its) = rest.split_at(at);
                    if its.starts_with("//") {
                        now = Now::Code;
                        break;
                    }
                    let letter = before.trim_end_matches('#');
                    if its.starts_with('"') && letter.ends_with('r') {
                        let marks = before.len() - letter.len();
                        (Now::Raw(format!("\"{}", "#".repeat(marks))), after(at + 1))
                    } else if its.starts_with('"') {
                        (Now::Plain, after(at + 1))
                    } else if its.starts_with("'\\") || its.starts_with("'\"'") {
                        (Now::Code, after(at + 3))
                    } else {
                        // The quote of a lifetime, or of a letter that is no quote itself.
                        (Now::Code, after(at + 1))
                    }
                }
                Now::Plain => match rest.find(['"', '\\']) {
                    None => {
                        now = Now::Plain;
                        break;
                    }
                    Some(at) if after(at).starts_with('"') => (Now::Code, after(at + 1)),
                    // It hides one character, and at the end of a line that is the end.
                    Some(at) => {
                        let hidden = after(at + 1).chars().next().map_or(0, char::len_utf8);
                        (Now::Plain, after(at + 1 + hidden))
                    }
                },
                Now::Raw(end) => match rest.find(&end) {
                    None => {
                        now = Now::Raw(end);
                        break;
                    }
                    Some(at) => (Now::Code, after(at + end.len())),
                },
            }
        }
    }
    all
}
/// `a/../b` is `b`, as git writes it.
fn without_dots(path: &Path) -> PathBuf {
    let mut plain = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir if plain.file_name().is_some() => _ = plain.pop(),
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) | Component::RootDir => plain.push(part),
            Component::Normal(name) => plain.push(name),
        }
    }
    plain
}
/// Where its last bracket is, if that is there yet.
fn end_of_attribute(code: &str) -> Option<usize> {
    let mut open = 0;
    code.find(|c| {
        open += i32::from(c == '[') - i32::from(c == ']');
        c == ']' && open == 0
    })
}
/// `pub(crate) mod a` is `mod a`.
fn without_visibility(item: &str) -> &str {
    let Some(rest) = item.strip_prefix("pub") else {
        return item;
    };
    let rest = rest.strip_prefix('(').map_or(rest, |within| {
        within.split_once(')').map_or(within, |(_, rest)| rest)
    });
    rest.trim_start()
}

const ALL: [Build; 3] = [Build::KVM, Build::MAC, Build::ARM_LINUX];
/// The tests that only a planted build runs, and that no mistake names, nor a step in `steps`, which is `checks.yml`. The runner
/// runs only what a mistake names, so no pull request would ever run them.
pub fn run_by_nobody(tests: &[Test], all: &[Planted], steps: &str) -> Vec<String> {
    let named: BTreeSet<_> = (all.iter())
        .flat_map(|mistake| mistake.tests)
        .map(|witness| witness.test)
        .collect();
    let mut each_step = vec![Vec::new()];
    for line in steps.lines().map(str::trim_start) {
        if line.starts_with("- ") {
            each_step.push(Vec::new())
        }
        if let Some(step) = each_step.last_mut()
            && !line.starts_with('#')
        {
            step.extend(line.split_whitespace())
        }
    }
    // With a planted build of its package that has the test, and doesn't ignore it.
    let has_a_step = |test: &Test| {
        let package = test.name.split(' ').next().unwrap_or_default();
        each_step.iter().any(|step| {
            let has = |two: [&str; 2]| step.windows(2).any(|it| it == two);
            let runs = |on: Build| match step.contains(&"--release") {
                true => test.runs(on.with_mistakes().released()),
                false => test.runs(on.with_mistakes()),
            };
            let its_build = has(["-p", package]) && has(["--cfg", "carrick_planted"]);
            step.contains(&test.path())
                && (wrong!(AnyStepWillDo) || its_build && ALL.into_iter().any(runs))
        })
    };
    tests
        .iter()
        .filter(|test| test.needs_mistakes())
        .filter(|test| !named.contains(&test.name[..]) && !has_a_step(test))
        .map(|Test { name, at, .. }| {
            format!("{at}: only a planted build runs `{name}`, and no mistake names it, so no pull request runs it")
        })
        .collect()
}
/// The mistakes with a test that doesn't run everywhere where the runner tries them. It would say so itself, but only there.
pub fn missing_somewhere(tests: &[Test], all: &[Planted]) -> Vec<String> {
    let mut missing = Vec::new();
    for mistake in all {
        let tried: &[Build] = match mistake.only_on {
            None => &[Build::KVM, Build::MAC],
            Some("x86_64") => &[Build::KVM],
            Some("aarch64") => &[Build::MAC],
            Some("aarch64-linux") => &[Build::ARM_LINUX],
            // Miri, on whatever machine.
            Some(_) => &[],
        };
        let witness_applies = |only_on: Option<&str>, on: &Build| match only_on {
            None => true,
            Some("linux") => on.os == "linux",
            // The jobs that try all of them have x86-64.
            Some("github") => *on == Build::KVM,
            Some("x86_64") => *on == Build::KVM,
            Some("aarch64") => *on == Build::MAC,
            Some("aarch64-linux") => *on == Build::ARM_LINUX,
            Some(_) => false,
        };
        if !mistake.tests.is_empty() {
            for on in tried {
                if !mistake.tests.iter().any(|w| witness_applies(w.only_on, on)) {
                    let (name, Build { os, arch, .. }) = (mistake.name, on);
                    missing.push(format!("{name} has no test that runs on {os} with {arch}"));
                }
            }
        }
        for witness in mistake.tests {
            let its = || tests.iter().filter(|test| test.name == witness.test);
            // A macro may have made it.
            let Some(Test { at, .. }) = its().next() else {
                continue;
            };
            for on in tried {
                if !witness_applies(witness.only_on, on) {
                    continue;
                }
                if !its().any(|test| test.runs(on.with_mistakes())) {
                    let (name, test, Build { os, arch, .. }) = (mistake.name, witness.test, on);
                    missing.push(format!(
                        "{at}: `{test}` doesn't run on {os} with {arch}, and {name} needs it there"
                    ))
                }
            }
        }
    }
    missing
}

/// Do we know that this program has no machine, on any CPU? The runner asks the symbols of what it has built, and we read only the
/// sources. If we take one for a program with a machine, the runner still says so.
fn has_no_machine(package: &str, of: &Program) -> bool {
    match (package, of) {
        ("carrick-hvf" | "carrick-kvm", _) | ("carrick", Program::Library) => false,
        // It starts none on arm64, so it's on that list.
        ("carrick-bare", Program::Tests(name)) if name == "kvm" => false,
        ("carrick" | "carrick-bare" | "carrick-ladder", Program::Tests(name)) => {
            let mut its = NO_MACHINE.iter();
            its.any(|file| file.package == package && file.name == name)
        }
        _ => true,
    }
}
/// The mistakes that say `only_waits` with a test that has no machine to wait beside, and those that say `only_builds` with one that may
/// have a machine. The runner calls both an error, but only at the end of a whole run.
pub fn in_the_wrong_company(tests: &[Test], all: &[Planted]) -> Vec<String> {
    let mut errors = Vec::new();
    for mistake in all {
        let Some(why) = mistake.beside else { continue };
        for witness in mistake.tests {
            let its = || tests.iter().filter(|test| test.name == witness.test);
            let package = witness.test.split(' ').next().unwrap_or_default();
            // A macro may have made it.
            let Some(Test { at, .. }) = its().next() else {
                continue;
            };
            let has_none = its().all(|test| has_no_machine(package, &test.of));
            let (name, test) = (mistake.name, witness.test);
            match why {
                Beside::Waits { .. } if has_none && !wrong!(AnyoneMayOnlyWait) => errors.push(format!(
                    "{at}: `{test}` has no machine to wait beside, and {name} says `only_waits`. Give that test a mistake of its own"
                )),
                Beside::Builds { .. } if !has_none && !wrong!(AnyoneMayOnlyBuild) => errors.push(format!(
                    "{at}: `{test}` may start a machine, and {name} says `only_builds`. `tests/only_builds.rs` is for tests that never do"
                )),
                Beside::Waits { .. } | Beside::Builds { .. } => {}
            }
        }
    }
    errors
}

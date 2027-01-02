//! Which planted mistakes a change can reach. A full run of a pull request tries only those (`scripts/mistakes.sh --since`),
//! a quick one those that the change is about (`--near`), and a batch and the night try all of them.
//!
//! **A file that nobody knows tries whatever it could have to do with** ([`What`]). A mistake is left out only if we know each file that
//! has changed, and none of them reaches it. So a new helper is safe from its first day, and so is a new crate. Cargo knows whose
//! tests can run through a crate.
//!
//! **What it can't see:** a change of what ships can make a test of another file notice less. Then the batch says so, and that the pull
//! request had left the mistake out (#5011).

use crate::{
    facts,
    lanes::LANES,
    part::{Part, without_dots},
    plant::APART,
    sources::{Program, Test},
};
use carrick_wire::{Planted, wrong};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, btree_map::Entry},
    env, fmt, fs, io,
    path::Path,
    process::Command,
};

/// A path from the root of the repository, as git writes it.
type File = String;

/// All our Rust files, but for the programs that we run.
pub struct Tree {
    files: BTreeMap<File, Source>,
    packages: Packages,
    /// Where each word is that could be the name of a mistake, but for the lists.
    places: HashMap<Box<str>, Vec<File>>,
    /// Those that are in a library or a program also when nobody tests it.
    product: BTreeSet<File>,
    borrowed: Vec<Borrowed>,
}
/// A `#[path = ".."]` in a file that is in no folder `tests`.
struct Borrowed {
    /// The end of a path, from the last `..` on: `carrick-guest-linux/tests/model/family.rs`.
    file: File,
    /// The package of whoever names it.
    by: String,
}
/// What a file names, in its code and not in its comments.
struct Source {
    code: String,
    words: HashSet<Box<str>>,
    /// Longer ones, with a point or a hyphen in them: `rules.txt`, or `carrick-mem`.
    names: HashSet<Box<str>>,
}
impl Source {
    /// Walks `text` once to build `code` (without `//` lines), `words`, `names`, and (when
    /// `upper` is `Some`) the unique uppercase words in `text` (including comments, matching the
    /// prior `words(text)` scan for `Tree::places`).
    fn scan<'a>(text: &'a str, mut upper: Option<&mut HashSet<&'a str>>) -> Source {
        let mut code = String::with_capacity(text.len() + 1);
        let mut words: HashSet<Box<str>> = HashSet::new();
        let mut names: HashSet<Box<str>> = HashSet::new();
        for line in text.lines() {
            let is_comment = line.trim_start().starts_with("//");
            if !is_comment {
                code.push_str(line);
                code.push('\n');
            } else if upper.is_none() {
                continue;
            }
            let bytes = line.as_bytes();
            let len = bytes.len();
            let mut i = 0;
            let mut word_start: Option<usize> = None;
            let mut name_start: Option<usize> = None;
            let mut name_has_punct = false;
            while i < len {
                let b = bytes[i];
                let (step, is_word, is_punct) = if b < 0x80 {
                    (
                        1,
                        b.is_ascii_alphanumeric() || b == b'_',
                        b == b'.' || b == b'-',
                    )
                } else {
                    let ch = line[i..].chars().next().expect("valid utf-8");
                    (ch.len_utf8(), !is_no_word(ch), false)
                };
                if is_word {
                    if word_start.is_none() {
                        word_start = Some(i);
                    }
                    if !is_comment && name_start.is_none() {
                        name_start = Some(i);
                        name_has_punct = false;
                    }
                } else {
                    if let Some(start) = word_start.take() {
                        let w = &line[start..i];
                        if let Some(seen) = upper.as_deref_mut()
                            && starts_uppercase(w)
                        {
                            seen.insert(w);
                        }
                        if !is_comment && !words.contains(w) {
                            words.insert(Box::from(w));
                        }
                    }
                    if !is_comment {
                        if is_punct {
                            if name_start.is_none() {
                                name_start = Some(i);
                            }
                            name_has_punct = true;
                        } else if let Some(start) = name_start.take() {
                            if name_has_punct {
                                let n = line[start..i].trim_matches('.');
                                if n.bytes().any(|c| c == b'.' || c == b'-') && !names.contains(n) {
                                    names.insert(Box::from(n));
                                }
                            }
                            name_has_punct = false;
                        }
                    }
                }
                i += step;
            }
            if let Some(start) = word_start {
                let w = &line[start..len];
                if let Some(seen) = upper.as_deref_mut()
                    && starts_uppercase(w)
                {
                    seen.insert(w);
                }
                if !is_comment && !words.contains(w) {
                    words.insert(Box::from(w));
                }
            }
            if !is_comment
                && name_has_punct
                && let Some(start) = name_start
            {
                let n = line[start..len].trim_matches('.');
                if n.bytes().any(|c| c == b'.' || c == b'-') && !names.contains(n) {
                    names.insert(Box::from(n));
                }
            }
        }
        Source { code, words, names }
    }
    /// Has it something that only tests have, besides a module of its own? Then any test of its package may use that.
    fn helps_tests(&self) -> bool {
        let mut lines = self.code.lines().map(str::trim);
        while let Some(line) = lines.next() {
            let condition = line
                .strip_prefix("#[cfg(")
                .or(line.strip_prefix("#[cfg_attr("));
            if !condition.is_some_and(|it| words(it).any(|word| word == "test")) {
                continue;
            }
            let item = lines.by_ref().find(|line| !line.starts_with("#["));
            if !item.is_some_and(|item| item.starts_with("mod ")) {
                return true;
            }
        }
        false
    }
}

/// What the files outside of `tests` take in by a path.
fn borrowed(files: &BTreeMap<File, Source>, packages: &Packages) -> Vec<Borrowed> {
    let mut all = Vec::new();
    for (at, its) in files.iter().filter(|(at, _)| !at.contains("/tests/")) {
        let Some((by, _)) = packages.of_file(at) else {
            continue;
        };
        let paths = its.code.split("path = \"").skip(1);
        let paths = paths.filter_map(|rest| rest.split_once('"'));
        all.extend(paths.map(|(path, _)| Borrowed {
            file: without_dots(path),
            by: by.to_owned(),
        }))
    }
    all
}
/// The files that `mod` lines lead to, from `lib.rs` or `main.rs` on. No such line is there only for tests.
fn product(files: &BTreeMap<File, Source>) -> BTreeSet<File> {
    let mut all = BTreeSet::new();
    let is_root = |file: &&File| file.ends_with("/src/lib.rs") || file.ends_with("/src/main.rs");
    let mut next: Vec<File> = files.keys().filter(is_root).cloned().collect();
    while let Some(file) = next.pop() {
        if let Some(its) = files.get(&file)
            && all.insert(file.clone())
        {
            next.extend(modules(&file, &its.code))
        }
    }
    all
}
/// Where the modules of this file may be. One that a macro makes isn't among them, nor one with a condition that names tests or a
/// path of its own. So nobody knows these.
fn modules(file: &str, code: &str) -> Vec<File> {
    let (folder, name) = file.rsplit_once('/').unwrap_or(("", file));
    let folder = match name {
        "lib.rs" | "main.rs" | "mod.rs" => folder.to_owned(),
        _ => format!("{folder}/{}", stem(file)),
    };
    let mut all = Vec::new();
    // All that stands before an item and is about it.
    let mut about = String::new();
    for line in code.lines() {
        let is_open = about.matches('[').count() > about.matches(']').count();
        if line.starts_with("#[") || is_open {
            about.push_str(line);
            continue;
        }
        let is_apart = words(&about).any(|word| ["test", "path"].contains(&word));
        about.clear();
        let item = line.strip_suffix(';').map(|item| item.rsplit_once("mod "));
        if let Some(Some((before, name))) = item
            && (before.is_empty() || before.starts_with("pub"))
            && !is_apart
        {
            all.extend(["", "/mod"].map(|end| format!("{folder}/{name}{end}.rs")))
        }
    }
    all
}

/// Our packages, and which of them run through which.
#[derive(Debug, Default)]
pub struct Packages(BTreeMap<String, Package>);
/// What cargo says of a package, and what its files say.
#[derive(Debug, Default)]
pub struct Package {
    /// `crates/carrick-mem/`
    pub folder: File,
    /// Whoever uses this one uses these too.
    pub uses: BTreeSet<String>,
    /// Only its tests use these.
    pub tests_use: BTreeSet<String>,
}
/// When a package uses another one.
#[derive(Clone, Copy, Debug)]
enum Uses {
    Always,
    InTests,
}
impl Packages {
    /// Asks cargo.
    ///
    /// # Errors
    /// If cargo doesn't answer, or not as we know it.
    fn ask(root: &Path) -> io::Result<Packages> {
        let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut cargo = Command::new(cargo);
        cargo.args(["metadata", "--no-deps", "--locked", "--offline"]);
        let ran = cargo
            .args(["--format-version", "1"])
            .current_dir(root)
            .output()?;
        let said = String::from_utf8_lossy(&ran.stderr).into_owned();
        let all: Value = match ran.status.success() {
            true => serde_json::from_slice(&ran.stdout)?,
            false => return Err(io::Error::other(said)),
        };
        Packages::of(&all, root).ok_or_else(|| io::Error::other("cargo metadata has changed"))
    }
    /// What cargo has said, if that is as we know it.
    fn of(all: &Value, root: &Path) -> Option<Packages> {
        let root = root.canonicalize().ok()?;
        let mut packages = BTreeMap::new();
        for its in all.get("packages")?.as_array()? {
            let folder = Path::new(its.get("manifest_path")?.as_str()?).parent()?;
            let folder = folder.canonicalize().ok()?;
            let folder = folder.strip_prefix(&root).ok()?.to_str()?;
            let mut package = Package {
                folder: format!("{folder}/"),
                ..Package::default()
            };
            for used in its.get("dependencies")?.as_array()? {
                let kind = match used.get("kind")?.as_str() {
                    Some("dev") => &mut package.tests_use,
                    Some(_) | None => &mut package.uses,
                };
                kind.insert(used.get("name")?.as_str()?.to_owned());
            }
            packages.insert(its.get("name")?.as_str()?.to_owned(), package);
        }
        Some(Packages(packages))
    }
    /// A package may build another one when it runs, or read its files, and cargo doesn't know. Then it says its name.
    fn hear(&mut self, files: &BTreeMap<File, Source>) {
        let is_script = |within: &str| within.starts_with("build");
        self.hear_in(files, |_, within| is_script(within).then_some(Uses::Always));
        // What ships builds nothing when it runs. So if one of its sources names a package, that's in a test.
        let ships: BTreeSet<String> = self.behind(SHIPS).into_iter().map(str::to_owned).collect();
        self.hear_in(files, |name, within| match () {
            () if is_script(within) => None,
            () if within.starts_with("tests/") || ships.contains(name) => Some(Uses::InTests),
            () => Some(Uses::Always),
        })
    }
    fn hear_in(
        &mut self,
        files: &BTreeMap<File, Source>,
        uses: impl Fn(&str, &str) -> Option<Uses>,
    ) {
        let mut heard = Vec::new();
        for (file, its) in files.iter().filter(|(file, _)| !is_a_list(file)) {
            let Some((name, package)) = self.of_file(file) else {
                continue;
            };
            let Some(uses) = uses(name, &file[package.folder.len()..]) else {
                continue;
            };
            let said = its
                .names
                .iter()
                .filter(|name| self.0.contains_key(name.as_ref()));
            heard.extend(said.map(|word| (name.to_owned(), uses, word.to_string())))
        }
        for (name, uses, word) in heard {
            if let Some(package) = self.0.get_mut(&name) {
                let of = match uses {
                    Uses::Always => &mut package.uses,
                    Uses::InTests => &mut package.tests_use,
                };
                of.insert(word);
            }
        }
    }
    /// The package that has this file in its folder.
    fn of_file(&self, file: &str) -> Option<(&str, &Package)> {
        let mut its = self.0.iter();
        its.find(|(_, package)| file.starts_with(&package.folder))
            .map(|(name, package)| (&name[..], package))
    }
    /// All that these use, and they themselves.
    fn behind<'a>(&'a self, from: impl IntoIterator<Item = &'a str>) -> BTreeSet<&'a str> {
        let mut all = BTreeSet::new();
        let mut next: Vec<&str> = from.into_iter().collect();
        while let Some(name) = next.pop() {
            if all.insert(name) {
                let its = self.0.get(name).into_iter();
                next.extend(its.flat_map(|package| &package.uses).map(|it| &it[..]))
            }
        }
        all
    }
    /// The packages with tests that can run through this one.
    fn tested_through(&self, name: &str) -> BTreeSet<&str> {
        let runs_through = |(other, package): &(&String, &Package)| {
            let of_tests = package.tests_use.iter().map(|it| &it[..]);
            let from = of_tests.chain([&other[..]]);
            other.as_str() == name
                || self.behind(from).contains(name) && !wrong!(OnlyItsOwnTestsCount)
        };
        let its = self.0.iter().filter(runs_through);
        its.map(|(other, _)| &other[..]).collect()
    }
}

/// Inverted index over test files (`at.contains("/tests/")`) so `programs_with` walks edges in
/// O(1) per word/name instead of scanning every file in `Tree::files` on every BFS step.
struct TestIndex<'a> {
    test_files: Vec<(&'a str, &'a Source)>,
    by_pkg_word: HashMap<(&'a str, &'a str), Vec<&'a str>>,
    by_name: HashMap<&'a str, Vec<&'a str>>,
}

impl<'a> TestIndex<'a> {
    fn build(tree: &'a Tree) -> Self {
        let mut test_files = Vec::new();
        let mut by_pkg_word: HashMap<(&'a str, &'a str), Vec<&'a str>> = HashMap::new();
        let mut by_name: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
        for (at, its) in &tree.files {
            if !at.contains("/tests/") {
                continue;
            }
            let at_str = at.as_str();
            test_files.push((at_str, its));
            if let Some((pkg_name, pkg)) = tree.packages.of_file(at_str) {
                let after_pkg = &at_str[pkg.folder.len()..];
                if after_pkg.starts_with("tests/") {
                    for word in &its.words {
                        by_pkg_word
                            .entry((pkg_name, word.as_ref()))
                            .or_default()
                            .push(at_str);
                    }
                }
            }
            for name in &its.names {
                by_name.entry(name.as_ref()).or_default().push(at_str);
            }
        }
        Self {
            test_files,
            by_pkg_word,
            by_name,
        }
    }
}

impl Tree {
    /// # Errors
    /// If a file can't be read.
    pub fn read(root: &Path) -> io::Result<Tree> {
        let at_path = |path: &Path, why: io::Error| {
            io::Error::new(why.kind(), format!("{}: {why}", path.display()))
        };
        let mut all = BTreeMap::new();
        let mut folders: Vec<_> = ["crates", "third_party", "scripts"]
            .map(|folder| root.join(folder))
            .into();
        while let Some(folder) = folders.pop() {
            let entries = fs::read_dir(&folder).map_err(|why| at_path(&folder, why))?;
            for entry in entries {
                let path = entry.map_err(|why| at_path(&folder, why))?.path();
                let name = path.strip_prefix(root).unwrap_or(&path);
                let Some(name) = name.to_str().map(|name| name.replace('\\', "/")) else {
                    continue;
                };
                if path.is_dir() {
                    if !name.ends_with("/target") && name != PROGRAMS {
                        folders.push(path)
                    }
                } else if name.ends_with(".rs") {
                    let text = fs::read_to_string(&path).map_err(|why| at_path(&path, why))?;
                    all.insert(name, text);
                }
            }
        }
        Ok(Tree::of(all, Packages::ask(root)?))
    }
    fn of(files: BTreeMap<File, String>, mut packages: Packages) -> Tree {
        let mut places: HashMap<Box<str>, Vec<File>> = HashMap::new();
        let mut scanned = BTreeMap::new();
        for (name, text) in files {
            let source = if !is_a_list(&name) {
                let mut upper: HashSet<&str> = HashSet::new();
                let source = Source::scan(&text, Some(&mut upper));
                for word in upper {
                    if let Some(list) = places.get_mut(word) {
                        list.push(name.clone());
                    } else {
                        places.insert(Box::from(word), vec![name.clone()]);
                    }
                }
                source
            } else {
                Source::scan(&text, None)
            };
            scanned.insert(name, source);
        }
        packages.hear(&scanned);
        Tree {
            product: product(&scanned),
            borrowed: borrowed(&scanned, &packages),
            files: scanned,
            packages,
            places,
        }
    }
    /// The files of a test that no `fn` stands for. Whatever makes it has its name.
    fn made_by_a_macro(&self, test: &str) -> Vec<File> {
        let (package, path) = test.split_once(' ').unwrap_or(("", test));
        let name = path.rsplit("::").next().unwrap_or(path);
        let is_here = |file: &str| {
            let its = self.packages.of_file(file);
            its.is_some_and(|(its, _)| its == package) && !is_a_list(file)
        };
        self.that(|file, its| is_here(file) && its.words.contains(name))
            .collect()
    }
    /// The packages that have this file of somebody's tests in them, outside of their own `tests`. A file that ships has mistakes of its own
    /// in it, and they count: see [`What::Ships`].
    fn borrowers(&self, file: &str) -> impl Iterator<Item = &str> {
        let is_it = move |its: &&Borrowed| {
            let before = file.strip_suffix(&its.file);
            before.is_some_and(|before| before.ends_with('/')) && file.contains("/tests/")
        };
        let its = self.borrowed.iter().filter(is_it);
        its.map(|its| &its.by[..])
            .filter(|_| !wrong!(NobodyBorrowsATest))
    }
    /// The programs of tests that have this file of theirs in them, or one that names it, and so on.
    fn programs_with(&self, file: &str) -> BTreeSet<(String, String)> {
        let index = TestIndex::build(self);
        self.programs_with_index(file, &index)
    }
    fn programs_with_index<'a>(
        &'a self,
        file: &str,
        index: &TestIndex<'a>,
    ) -> BTreeSet<(String, String)> {
        let folder_of = |file: &str| match self.packages.of_file(file) {
            Some((_, package)) => format!("{}tests/", package.folder),
            None => String::new(),
        };
        let mut all: HashSet<&str> = HashSet::from([file]);
        let mut next: Vec<&str> = vec![file];
        while let Some(cur) = next.pop() {
            let (stem_cur, base_cur) = (stem(cur), base(cur));
            // A name like `rules.txt` may be put together from two.
            let folder = cur.rsplit('/').nth(1).filter(|it| *it != "tests");
            if let Some((pkg_name, _)) = self.packages.of_file(cur) {
                for key in [Some(stem_cur), folder].into_iter().flatten() {
                    if let Some(users) = index.by_pkg_word.get(&(pkg_name, key)) {
                        for &user in users {
                            if all.insert(user) {
                                next.push(user);
                            }
                        }
                    }
                }
                if let Some(users) = index.by_name.get(base_cur) {
                    for &user in users {
                        if all.insert(user) {
                            next.push(user);
                        }
                    }
                }
            } else {
                for &(at, its) in &index.test_files {
                    let names = its.words.contains(stem_cur)
                        || folder.is_some_and(|folder| its.words.contains(folder));
                    if (names || its.names.contains(base_cur)) && all.insert(at) {
                        next.push(at);
                    }
                }
            }
        }
        // `tests/native.rs`, `tests/native/mod.rs` and whatever else is in that folder are of `native`, if there is such a program.
        let program = |file: &&str| {
            let (name, _) = self.packages.of_file(file)?;
            let tests = folder_of(file);
            let first = file.strip_prefix(&tests)?.split('/').next()?;
            let program = first.strip_suffix(".rs").unwrap_or(first);
            let is_one = [format!("{program}.rs"), format!("{program}/main.rs")]
                .iter()
                .any(|root| self.files.contains_key(&format!("{tests}{root}")));
            is_one.then(|| (name.to_owned(), program.to_owned()))
        };
        all.iter().filter_map(program).collect()
    }
    /// Can whatever is in this file run any program, or read what we know of them?
    fn may_run_programs(&self, at: &str) -> bool {
        // In the package that has them, nobody needs to say its name.
        let ladder = PROGRAMS.trim_end_matches("programs");
        let Some(its) = self
            .files
            .get(at)
            .filter(|_| at.contains("/tests/") || !at.starts_with(ladder))
        else {
            return true;
        };
        let mut modules = first_of_paths(&its.code, "carrick_ladder").into_iter();
        its.names.contains("carrick-ladder") || modules.any(|its| !NO_PROGRAMS.contains(&its))
    }
    fn that<'a>(
        &'a self,
        is_one: impl Fn(&File, &Source) -> bool + 'a,
    ) -> impl Iterator<Item = File> + 'a {
        let all = (self.files.iter()).filter(move |(name, its)| is_one(name, its));
        all.map(|(name, _)| name.clone())
    }
}

const PROGRAMS: &str = "crates/carrick-ladder/programs";
/// The programs that our tests run, with their facts and records, what we know of each call, and the images. Only the package that
/// has them reads them, or one that says its name.
const OF_PROGRAMS: [&str; 4] = [
    "crates/carrick-ladder/calls/",
    "crates/carrick-ladder/images/",
    "crates/carrick-ladder/native/",
    "crates/carrick-ladder/programs/",
];
/// The modules of carrick-ladder that know no program. A test that names only these runs none of them. `kernels` isn't here: the
/// ladder's own kernels have a few programs in them.
const NO_PROGRAMS: [&str; 15] = [
    "alone", "barrier", "cpus", "fake_cpu", "folder", "gets_on", "hoard", "hosted", "lanes",
    "meetings", "mistakes", "one_each", "plant", "sources", "toy",
];
/// What ships, or will, and all that they use. A change there is a change of the product, and reaches what is planted in it.
/// Nothing uses our own x86-64 CPU yet but tests.
const SHIPS: [&str; 3] = ["carrick-linux", "carrick-oci", "carrick-soft-x86"];
/// Whatever begins like this decides over all mistakes: the runner, and the crate with `wrong!` in it.
const DECIDES: [&str; 5] = [
    "crates/carrick-ladder/src/bin/mistakes.rs",
    "crates/carrick-ladder/src/plant.rs",
    "crates/carrick-ladder/src/reach.rs",
    "crates/carrick-ladder/src/sources.rs",
    "crates/carrick-wire/",
];

/// What has changed.
#[derive(Debug, Default)]
pub struct Change {
    pub files: BTreeSet<File>,
    /// The mistakes whose entry in a list has: `crate_name::Name`.
    pub entries: BTreeSet<String>,
}

/// What git says about the repository in this folder.
///
/// # Errors
/// If git isn't there, or fails. The error has its words.
pub fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    let ran = Command::new("git").arg("-C").arg(root).args(args).output();
    let ran = ran.map_err(|why| format!("git: {why}"))?;
    match ran.status.success() {
        true => Ok(String::from_utf8_lossy(&ran.stdout).into_owned()),
        false => Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&ran.stderr)
        )),
    }
}

impl Change {
    /// What this tree has and `commit` hadn't when the two parted, committed or not.
    ///
    /// # Errors
    /// If git doesn't know that commit, or has too little of the history.
    pub fn since(commit: &str, root: &Path, all: &[Planted]) -> Result<Change, String> {
        let git = |args: &[&str]| git(root, args);
        let base = git(&["merge-base", "--end-of-options", commit, "HEAD"])?;
        let base = base.trim();
        let tracked = git(&["diff", "--name-only", "--no-renames", "-z", base])?;
        let new = git(&["ls-files", "--others", "--exclude-standard", "-z"])?;
        let files = tracked.split('\0').chain(new.split('\0'));
        let mut change = Change {
            files: files
                .filter(|file| !file.is_empty())
                .map(str::to_owned)
                .collect(),
            entries: BTreeSet::new(),
        };
        for file in change.files.iter().filter(|file| is_a_list(file)) {
            // One that has gone has no entries.
            let list = fs::read_to_string(root.join(file)).unwrap_or_default();
            let diff = [
                "diff",
                "--unified=0",
                "--no-renames",
                "--no-color",
                "--no-ext-diff",
                base,
                "--",
                file,
            ];
            let mut its = entries(all, file, &list, &git(&diff)?);
            change.entries.append(&mut its)
        }
        Ok(change)
    }
    /// The programs of ours that are new, or whose source or facts have changed. One that was only built again is as it was. And so is one
    /// that comes out of another source with the same bytes for both CPUs, as after a change of a comment: a test compares the committed
    /// files with what the source gives.
    pub fn programs(&self) -> Vec<&'static str> {
        if wrong!(NobodyKnowsWhoIsNew) {
            return Vec::new();
        }
        let has_changed = |name: &&str| {
            let folder = "crates/carrick-ladder/programs";
            let has = |file: &str| self.files.contains(&format!("{folder}/{file}"));
            let is_another = ["x86_64", "aarch64"].map(|cpu| has(&format!("{name}.{cpu}")));
            let is_another = is_another.contains(&true) || wrong!(AnyWordIsAnotherProgram);
            // Those with a C library have their files in an archive with others, so any new archive will do.
            let mut files = self.files.iter();
            let is_packed = files.any(|file| file.starts_with(folder) && file.ends_with(".tar.xz"));
            has(&format!("facts/{name}.rs"))
                || has(&format!("{name}.rs")) && is_another
                || has(&format!("std/src/bin/{name}.rs")) && is_packed
        };
        let all = facts::programs().map(|program| program.spec.name);
        all.filter(has_changed).collect()
    }
}

/// What we know of a file. Its order goes from what we know best to what we don't know at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    /// A list of mistakes. Its entries count, and not the file.
    List,
    /// A program of its own that is no test. Nobody has it in them, but these files name it. They have changed with it.
    Named(Vec<File>),
    /// These programs of tests have it in them: a package, and a file in its `tests`.
    Tests(BTreeSet<(String, String)>),
    /// A program that our tests run, or what we know of it. A test can run it in one of these packages.
    ForPrograms { runs_through: BTreeSet<String> },
    /// What ships, with mistakes of its own or tests: they count. If `helps`, the other tests of that package count too.
    Ships { helps: bool },
    /// It belongs to this package, and nobody knows more. So each test counts that can run through the package: all of these packages'.
    In {
        package: String,
        runs_through: BTreeSet<String>,
    },
    /// Nobody knows, or it decides over all of them.
    Anything,
}
/// Why a mistake is tried. The first one of these that is true, because it says most.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Why {
    /// Its entry has changed, with the words that its test has to say.
    Entry,
    /// It's planted in this file.
    Place(File),
    /// A test that has to notice it is in this file.
    Test(File),
    /// A test that has to notice it is in a program that has this file as a part, or reads it.
    Part(File),
    /// It's planted in this file, or a test that has to notice it is there. The file is as it was, and names a program that isn't.
    Names(File),
    /// A test that has to notice it runs programs, and this is one, or says something of one.
    Program(File),
    /// Nobody finds where it's planted.
    NoPlace,
    /// Nobody finds this test: a macro may have made it.
    NoTest(String),
    /// A test that has to notice it can run through the package of this file.
    Package(File, String),
    /// Nobody knows what this file can't reach.
    Everything(File),
}
impl Why {
    /// The file, if nobody knows more of it. Whoever doesn't change such a file leaves the mistake out.
    pub fn nobody_knows(&self) -> Option<&str> {
        match self {
            Why::Package(file, _) | Why::Everything(file) => Some(file),
            Why::Entry | Why::Place(_) | Why::Test(_) => None,
            Why::Part(_) | Why::Names(_) | Why::Program(_) => None,
            Why::NoPlace | Why::NoTest(_) => None,
        }
    }
    /// The change is about the mistake itself, or the file where it's planted, or the one that has its test. All others can be
    /// reached through something else. One file that every test has as a part would otherwise bring all of them.
    pub fn is_near(&self) -> bool {
        match self {
            Why::Entry | Why::Place(_) | Why::Test(_) => true,
            Why::Part(_) | Why::Names(_) | Why::Program(_) => wrong!(EverythingIsNear),
            Why::Package(..) | Why::Everything(_) => wrong!(EverythingIsNear),
            Why::NoPlace | Why::NoTest(_) => wrong!(EverythingIsNear),
        }
    }
}
impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Why::Entry => write!(f, "its entry has changed"),
            Why::Place(file) => write!(f, "it's planted in {file}"),
            Why::Test(file) => write!(f, "its test is in {file}"),
            Why::Part(file) => write!(f, "its test has {file} as a part, or reads it"),
            Why::Names(file) => write!(f, "{file} has it or its test, and names what has changed"),
            Why::Program(file) => write!(f, "its test runs programs, and {file} is about one"),
            Why::NoPlace => write!(f, "nobody finds where it's planted"),
            Why::NoTest(test) => write!(f, "nobody finds the source of `{test}`"),
            Why::Package(file, package) => {
                write!(f, "its test can run through {package}, which has {file}")
            }
            Why::Everything(file) => write!(f, "{file} can reach all of them"),
        }
    }
}

/// A test that has to notice a mistake, and what a change of a file can do to it.
struct Notices<'a> {
    package: &'a str,
    /// Its own source. A test that a macro makes may have more.
    files: Vec<File>,
    /// The programs of tests that it is in: a package, and a file in its `tests`.
    programs: BTreeSet<(String, String)>,
    /// All sources in them that belong to tests.
    parts: BTreeSet<File>,
    /// It may run any program that we have, or read what we know of them.
    runs_programs: bool,
}

/// What to say of a mistake that nobody notices in a batch, which tries them all: the pull requests in it may have left it out.
pub fn who_left_it_out(why: Option<&Why>) -> Option<String> {
    let Some(why) = why else {
        return Some(
            "NOBODY HAS TRIED THIS BEFORE: the pull requests in here left it out, because no change of theirs could reach it. Say \
             so in #5011."
                .to_owned(),
        );
    };
    if why.is_near() || wrong!(ABatchIsOneChange) {
        return None;
    }
    let Some(file) = why.nobody_knows() else {
        return Some(format!(
            "PERHAPS NOBODY HAS TRIED THIS BEFORE: {why}, but no change is about it. So a quick run leaves it out. If no pull request in \
             here had the full set, say it in #5011."
        ));
    };
    Some(format!(
        "PERHAPS NOBODY HAS TRIED THIS BEFORE: it is in reach only because little is known of files like {file}. A quick run has left \
         it out, and so has each pull request in here that didn't change such a file. If that's so, say it in #5011."
    ))
}

/// Our tests and their sources, to ask what a change can reach.
pub struct Rule<'a> {
    tree: &'a Tree,
    by_name: BTreeMap<&'a str, Vec<&'a Test>>,
    /// The programs that each file of tests is in.
    programs: BTreeMap<&'a str, BTreeSet<(String, String)>>,
    have_tests: BTreeSet<&'a str>,
    /// The packages of what ships.
    ship: BTreeSet<&'a str>,
}
impl<'a> Rule<'a> {
    pub fn new(tests: &'a [Test], tree: &'a Tree) -> Rule<'a> {
        let mut by_name: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for test in tests {
            by_name.entry(&test.name[..]).or_default().push(test)
        }
        let of_tests = tree.files.keys().filter(|file| file.contains("/tests/"));
        let index = TestIndex::build(tree);
        Rule {
            tree,
            by_name,
            programs: of_tests
                .map(|file| (&file[..], tree.programs_with_index(file, &index)))
                .collect(),
            have_tests: tests.iter().map(file_of).collect(),
            ship: tree.packages.behind(SHIPS),
        }
    }
    fn programs_with(&self, file: &str) -> BTreeSet<(String, String)> {
        match self.programs.get(file) {
            Some(known) => known.clone(),
            None if file.contains("/tests/") => self.tree.programs_with(file),
            None => BTreeSet::new(),
        }
    }
    fn notices(&self, name: &'a str) -> Notices<'a> {
        let package = name.split(' ').next().unwrap_or(name);
        let files = match self.by_name.get(name) {
            Some(its) => its.iter().map(|test| file_of(test).to_owned()).collect(),
            None => self.tree.made_by_a_macro(name),
        };
        let mut programs = BTreeSet::new();
        for test in self.by_name.get(name).into_iter().flatten() {
            if let Program::Tests(program) = &test.of {
                programs.insert((package.to_owned(), program.clone()));
            }
        }
        if programs.is_empty() {
            let its = files.iter().flat_map(|file| self.programs_with(file));
            programs.extend(its)
        }
        let its = |its: &BTreeSet<_>| !its.is_disjoint(&programs);
        let parts = self.programs.iter().filter(|(_, of)| its(of));
        let mut parts: BTreeSet<_> = parts.map(|(file, _)| (*file).to_owned()).collect();
        parts.extend(files.iter().cloned());
        let runs_programs = parts.iter().any(|part| self.tree.may_run_programs(part));
        Notices {
            package,
            files,
            programs,
            parts,
            runs_programs,
        }
    }
    /// Why a change of this file reaches this test, if it does.
    fn reaches(&self, file: &File, what: &What, test: &Notices) -> Option<Why> {
        let of_file = || self.tree.packages.of_file(file).map(|(name, _)| name);
        let reached = match what {
            _ if test.files.contains(file) => !wrong!(ATestsFileDoesntCount),
            What::List | What::Named(_) => false,
            What::Tests(programs) => !programs.is_disjoint(&test.programs),
            What::ForPrograms { runs_through } => {
                let names = |part: &File| {
                    let its = self.tree.files.get(part);
                    its.is_none_or(|its| its.words.contains(stem(file)))
                };
                runs_through.contains(test.package)
                    && (test.runs_programs || test.parts.iter().any(names))
            }
            What::Ships { helps } => *helps && of_file() == Some(test.package),
            What::In { runs_through, .. } => runs_through.contains(test.package),
            What::Anything => true,
        };
        let file = file.clone();
        reached.then(|| match what {
            _ if test.files.contains(&file) => Why::Test(file),
            What::ForPrograms { .. } => Why::Program(file),
            What::In { package, .. } => Why::Package(file, package.clone()),
            What::Anything => Why::Everything(file),
            What::List | What::Named(_) | What::Tests(_) | What::Ships { .. } => Why::Part(file),
        })
    }
    /// What this file is.
    pub fn what(&self, file: &str) -> What {
        let tree = self.tree;
        if DECIDES.iter().any(|begin| file.starts_with(begin)) && !is_a_list(file) {
            return What::Anything;
        }
        // Three rules asked who reads a document, and each forgot somebody (#5070). So nobody asks.
        if is_a_document(file) {
            return match wrong!(NobodyReadsADocument) {
                true => What::Named(Vec::new()),
                false => What::Anything,
            };
        }
        let Some((name, package)) = tree.packages.of_file(file) else {
            return What::Anything;
        };
        if is_a_list(file) {
            return What::List;
        }
        let runs_through = || -> BTreeSet<String> {
            let its = tree.packages.tested_through(name).into_iter();
            its.map(str::to_owned).collect()
        };
        if OF_PROGRAMS.iter().any(|begin| file.starts_with(begin)) {
            return What::ForPrograms {
                runs_through: runs_through(),
            };
        }
        let within = &file[package.folder.len()..];
        if within.starts_with("src/bin/") && file.ends_with(".rs") {
            // Cargo tells a test where the binary is, in a variable with its name.
            let of_cargo = format!("CARGO_BIN_EXE_{}", stem(file));
            let names = |its: &Source| {
                let is_there = |name: &str| its.names.contains(name) || its.words.contains(name);
                [base(file), stem(file), &of_cargo]
                    .into_iter()
                    .any(is_there)
            };
            return What::Named(tree.that(|at, its| at != file && names(its)).collect());
        }
        // It's a part of them too, and any of their tests may be made of it.
        let mut borrowers = tree.borrowers(file).peekable();
        if let Some(&first) = borrowers.peek() {
            let its = borrowers.flat_map(|by| tree.packages.tested_through(by));
            let its = its.map(str::to_owned);
            return What::In {
                package: first.to_owned(),
                runs_through: runs_through().into_iter().chain(its).collect(),
            };
        }
        let programs = self.programs_with(file);
        if !programs.is_empty() {
            return What::Tests(programs);
        }
        let ships = self.ship.contains(name) && within.starts_with("src/");
        let is_product = tree.product.contains(file) || wrong!(AnyModuleShips);
        match tree.files.get(file).filter(|_| ships) {
            Some(its) if its.code.contains("wrong!(") && is_product => What::Ships {
                helps: its.helps_tests(),
            },
            Some(_) if self.have_tests.contains(file) => What::Ships { helps: true },
            _ if wrong!(WhatNobodyKnowsIsNothing) => What::List,
            _ => What::In {
                package: name.to_owned(),
                runs_through: runs_through(),
            },
        }
    }
    /// Why each of these mistakes is tried, or `None` if the change can't reach it.
    pub fn reach(&self, all: &[Planted], change: &Change) -> Vec<Option<Why>> {
        // Whoever names a program has changed with it.
        let mut known: BTreeMap<File, What> = BTreeMap::new();
        let mut next: Vec<File> = change.files.iter().cloned().collect();
        while let Some(file) = next.pop() {
            let Entry::Vacant(place) = known.entry(file) else {
                continue;
            };
            let what = self.what(place.key());
            if let What::Named(readers) = &what {
                next.extend(readers.iter().cloned())
            }
            place.insert(what);
        }
        let mut witnesses: BTreeMap<&str, Notices> = BTreeMap::new();
        let of = |mistake: &Planted| -> Option<Why> {
            let mut why: Vec<Why> = Vec::new();
            if change.entries.contains(mistake.name) {
                why.push(Why::Entry)
            }
            let name = mistake.name.rsplit("::").next().unwrap_or(mistake.name);
            let Some(places) = self.tree.places.get(name) else {
                return Some(why.pop().unwrap_or(Why::NoPlace));
            };
            let itself = |file: &File| change.files.contains(file);
            let places = places.iter().filter(|place| known.contains_key(*place));
            why.extend(places.map(|place| match itself(place) {
                true => Why::Place(place.clone()),
                false => Why::Names(place.clone()),
            }));
            for test in mistake.tests.iter().map(|it| it.test) {
                let test_is = witnesses.entry(test).or_insert_with(|| self.notices(test));
                if test_is.files.is_empty() {
                    why.push(Why::NoTest(test.to_owned()))
                }
                let of_file = |(file, what): (&File, &What)| {
                    let why = self.reaches(file, what, test_is)?;
                    if let Why::Test(file) = &why
                        && !itself(file)
                    {
                        return Some(Why::Names(file.clone()));
                    }
                    Some(why)
                };
                why.extend(known.iter().filter_map(of_file).min())
            }
            why.into_iter().min()
        };
        all.iter().map(of).collect()
    }
}
/// `crates/carrick-mem/tests/a.rs`, without the line.
fn file_of(test: &Test) -> &str {
    let at = test.at.rsplit_once(':');
    at.map_or(&test.at, |(file, _)| file)
}

fn is_a_list(file: &str) -> bool {
    file.ends_with("/src/mistakes.rs") || file.contains("/src/mistakes/")
}
fn stem(file: &str) -> &str {
    let mut parts = file.rsplit('/');
    let name = parts.next().unwrap_or(file);
    match name {
        // A folder is a module too.
        "mod.rs" | "main.rs" => parts.next().unwrap_or(name),
        _ => name.split('.').next().unwrap_or(name),
    }
}
fn base(file: &str) -> &str {
    file.rsplit('/').next().unwrap_or(file)
}
fn is_a_document(file: &str) -> bool {
    file.starts_with("docs/") || file.ends_with(".md")
}
fn is_no_word(c: char) -> bool {
    !c.is_alphanumeric() && c != '_'
}
fn starts_uppercase(word: &str) -> bool {
    let first = word.as_bytes()[0];
    if first < 0x80 {
        first.is_ascii_uppercase()
    } else {
        word.starts_with(char::is_uppercase)
    }
}
/// `a` for each `root::a` and for each in `root::{a, ..}`.
fn first_of_paths<'a>(code: &'a str, root: &str) -> BTreeSet<&'a str> {
    let mut all = BTreeSet::new();
    let whole = format!("{root}::");
    for (at, _) in code.match_indices(&whole) {
        let rest = &code[at + whole.len()..];
        let Some(within) = rest.strip_prefix('{') else {
            all.extend(words(rest).next());
            continue;
        };
        let mut open = 1;
        let end = within.find(|c| {
            open += i32::from(c == '{') - i32::from(c == '}');
            open == 0
        });
        let mut open = 0;
        let each = within[..end.unwrap_or(within.len())].split(|c| {
            open += i32::from(c == '{') - i32::from(c == '}');
            c == ',' && open == 0
        });
        all.extend(each.filter_map(|it| words(it).next()))
    }
    all
}
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(is_no_word).filter(|word| !word.is_empty())
}

/// The mistakes of `list`, a file of ours, whose entries `diff` changes. That is what `git diff --unified=0` says about this file.
/// A line before the first entry counts for all of them.
pub fn entries(all: &[Planted], file: &str, list: &str, diff: &str) -> BTreeSet<String> {
    let krate = file.split("/src/").next().unwrap_or(file);
    let krate = krate.rsplit('/').next().unwrap_or(krate);
    let krate = krate.replace('-', "_");
    let full = |name: &str| format!("{krate}::{name}");
    let known: BTreeSet<&str> = all.iter().map(|mistake| mistake.name).collect();
    // Each line's entry, or none before the first. What stands above an entry says what it is.
    let mut of_line: Vec<Option<String>> = Vec::new();
    let mut waiting = 0;
    let mut last = None;
    for line in list.lines() {
        let line = line.trim();
        let first = words(line).next().map(full);
        let begins = first.filter(|name| known.contains(&name[..]) && line.contains("=>"));
        if let Some(name) = begins {
            last = Some(name);
            let from = of_line.len() - waiting;
            of_line[from..].fill(last.clone());
            waiting = 0
        } else if line.starts_with("///") {
            waiting += 1
        } else {
            waiting = 0
        }
        of_line.push(last.clone())
    }
    let mut changed = BTreeSet::new();
    for hunk in diff.lines().filter_map(|line| line.strip_prefix("@@ ")) {
        let new = hunk.split(' ').find_map(|part| part.strip_prefix('+'));
        let mut numbers = new
            .unwrap_or("")
            .split(',')
            .map(|number| number.parse::<usize>().ok());
        let (from, count) = (
            numbers.next().flatten(),
            numbers.next().map_or(Some(1), |count| count),
        );
        // A line that only went away was behind this one.
        let lines = from
            .zip(count)
            .map(|(from, count)| from..from + count.max(1));
        for line in lines.unwrap_or(0..1) {
            match of_line.get(line.wrapping_sub(1)) {
                Some(Some(name)) => _ = changed.insert(name.clone()),
                Some(None) | None => changed.extend(
                    known
                        .iter()
                        .filter(|name| name.starts_with(&full("")))
                        .map(|name| (*name).to_owned()),
                ),
            }
        }
    }
    changed
}

/// The mistakes that name a test which isn't in the package that they say, because it has moved or has another name now. The runner
/// calls that an error too, but only a run that tries this very mistake.
///
/// Of a test that a macro makes, the sources have only its last name. So such a one counts as there if any code of its package has that word.
/// That misses a test which has moved within its package.
pub fn named_in_vain(all: &[Planted], tests: &[Test], tree: &Tree) -> Vec<String> {
    let names: BTreeSet<_> = tests.iter().map(|test| &test.name[..]).collect();
    let is_there = |test: &str| {
        names.contains(test) || !tree.made_by_a_macro(test).is_empty() || wrong!(AnyNameIsATest)
    };
    let mut vain = Vec::new();
    for mistake in all {
        let its = mistake.tests.iter().map(|witness| witness.test);
        for test in its.filter(|test| !is_there(test)) {
            let is_called_that = |one: &&&str| last_name(one) == last_name(test);
            let others: Vec<_> = names.iter().filter(is_called_that).copied().collect();
            let instead = match &others[..] {
                [] => String::new(),
                others => format!(". Is it `{}`?", others.join("` or `")),
            };
            let name = mistake.name;
            vain.push(format!(
                "{name} names `{test}`, and there is no such test{instead}"
            ))
        }
    }
    vain
}
/// Of `package test::path`.
fn last_name(test: &str) -> &str {
    test.rsplit([' ', ':']).next().unwrap_or(test)
}

/// The tests that only a build with planted mistakes runs, and that nobody would run now, because all of their mistakes are left
/// out. Nothing else runs them either, so they have to pass at least with nothing planted.
pub fn left_alone(all: &[Planted], reached: &[Option<Why>], tests: &[Test]) -> Vec<&'static str> {
    let of = |is_tried: bool| -> BTreeSet<&'static str> {
        let its = all.iter().zip(reached);
        let its = its.filter(|(_, why)| why.is_some() == is_tried);
        let its = its.flat_map(|(mistake, _)| mistake.tests);
        its.map(|witness| witness.test).collect()
    };
    let (tried, left) = (of(true), of(false));
    let needs_mistakes = |name: &&str| {
        let mut its = tests.iter().filter(|test| test.name == **name);
        its.any(Test::needs_mistakes) && !wrong!(NobodyRunsItAnyMore)
    };
    left.difference(&tried)
        .copied()
        .filter(needs_mistakes)
        .collect()
}

/// What `scripts/mistakes.sh` is asked for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Asked {
    /// A part, a lane, `list`, or nothing.
    pub what: Option<String>,
    /// Only what the change since then can reach.
    pub since: Option<String>,
    /// All of them, but for those that aren't noticed it says whether they could be reached.
    pub all: bool,
    /// Only those that the change is about: [`Why::is_near`]. Somebody else tries the others.
    pub near: bool,
}
impl Asked {
    /// # Errors
    /// If it isn't understood. Then nobody tries anything.
    pub fn read(args: impl IntoIterator<Item = String>) -> Result<Asked, String> {
        let mut asked = Asked::default();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            match &arg[..] {
                "--since" => {
                    let commit = args.next().ok_or("--since which commit?")?;
                    asked.since = Some(commit)
                }
                "--all" => asked.all = true,
                "--near" => asked.near = true,
                _ if asked.what.is_none() && !arg.starts_with('-') => asked.what = Some(arg),
                _ => return Err(format!("what is {arg:?}?")),
            }
        }
        if asked.all && asked.since.is_none() {
            return Err("without --since it's always all of them".to_owned());
        }
        if asked.near && (asked.since.is_none() || asked.all) {
            return Err("--near goes with --since, and without --all".to_owned());
        }
        if let Some(what) = asked.what.as_deref().filter(|what| !is_known(what)) {
            let lanes: Vec<_> = LANES.iter().map(|lane| lane.name).collect();
            let (apart, lanes) = (APART.join("`, `"), lanes.join(", "));
            return Err(format!(
                "it knows `list`, `check`, `{apart}`, a lane ({lanes}), a part as `1/8`, or nothing at all, and not {what:?}"
            ));
        }
        if asked.what.as_deref() == Some("miri") && asked.since.is_some() {
            return Err("`miri` has only a few, and always tries them all".to_owned());
        }
        Ok(asked)
    }
}

/// Whether `mistakes.sh` can be asked for this.
fn is_known(what: &str) -> bool {
    let is_a_part = matches!(Part::named(what), Some(Part::OneOf { .. }));
    let is_a_lane = LANES.iter().any(|lane| lane.name == what);
    is_a_part || is_a_lane || matches!(what, "list" | "check") || APART.contains(&what)
}
/// How a workflow calls the script.
const CALL: &str = "scripts/mistakes.sh";
/// The calls of `mistakes.sh` in this workflow that it refuses, and why. Where GitHub fills something in, each of its values is a call.
pub fn refused_calls(workflow: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let mut parts = Vec::new();
    for line in workflow.lines() {
        let is_a_job = line.starts_with("  ") && !line.starts_with("   ") && line.ends_with(':');
        if is_a_job {
            parts.clear()
        }
        let line = line.trim();
        if let Some(names) = line.strip_prefix("part: [") {
            parts = names
                .trim_end_matches(']')
                .split(", ")
                .map(str::to_owned)
                .collect()
        }
        let call = line.split_once(CALL).filter(|_| !line.starts_with('#'));
        let Some((_, args)) = call else { continue };
        match filled_in(args, &parts) {
            Ok(calls) => errors.extend(calls.into_iter().filter_map(|args| {
                let words = args.split_whitespace().map(str::to_owned);
                let why = Asked::read(words).err()?;
                (!wrong!(AWorkflowMayAskAnything)).then(|| format!("`{CALL}{args}`: {why}"))
            })),
            Err(what) => errors.push(format!(
                "`{CALL}{args}`: nobody here knows what `{what}` gives"
            )),
        }
    }
    errors
}
/// These words with each value that GitHub can put into them: a part of the job's matrix, or one of the words that a condition chooses from.
/// `Err` has what it doesn't know.
fn filled_in(args: &str, parts: &[String]) -> Result<Vec<String>, String> {
    let Some((before, rest)) = args.split_once("${{") else {
        return Ok(vec![args.to_owned()]);
    };
    let (what, after) = rest.split_once("}}").ok_or(rest)?;
    let what = what.trim();
    let values: Vec<String> = if what == "matrix.part" {
        parts.to_vec()
    } else {
        // `A && 'one' || B && 'two' || ''`
        let chosen = what
            .split(" || ")
            .map(|one| one.rsplit(" && ").next().unwrap_or(one));
        let word = |one: &str| Some(one.strip_prefix('\'')?.strip_suffix('\'')?.to_owned());
        chosen.map(word).collect::<Option<_>>().ok_or(what)?
    };
    if values.is_empty() {
        return Err(what.to_owned());
    }
    let mut calls = Vec::new();
    for after in filled_in(after, parts)? {
        calls.extend(values.iter().map(|value| format!("{before}{value}{after}")))
    }
    Ok(calls)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{folder::Folder, sources::tests_in};
    use carrick_wire::Witness;

    const fn planted(name: &'static str, tests: &'static [Witness]) -> Planted {
        Planted {
            name,
            list: "carrick_mem::mistakes",
            tests,
            only_on: None,
            beside: None,
        }
    }
    const fn by(test: &'static str) -> Witness {
        Witness {
            test,
            says: "",
            only_on: None,
        }
    }
    const ALL: [Planted; 8] = [
        planted("carrick_mem::Near", &[by("carrick-mem near::tests::one")]),
        planted("carrick_mem::Far", &[by("carrick-ladder helped")]),
        planted(
            "carrick_mem::Many",
            &[by("carrick-ladder deep::all_of_them")],
        ),
        planted("carrick_mem::Order", &[by("carrick-mem in_any_order")]),
        planted("carrick_mem::Real", &[by("carrick-ladder on_a_real_cpu")]),
        planted("carrick_mem::Lost", &[by("carrick-ladder helped")]),
        planted("carrick_mem::Made", &[by("carrick-ladder made_by_a_macro")]),
        planted("carrick_mem::Nobodys", &[by("carrick-mem nobody_has_it")]),
    ];
    /// What ships is carrick-linux with carrick-mem. Its tests use carrick-model, and nobody says what that is.
    const FILES: [(&str, &str); 33] = [
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]",
        ),
        (
            "crates/carrick-linux/Cargo.toml",
            "[package]\nname = \"carrick-linux\"\n[dependencies]\ncarrick-mem = { path = \"../carrick-mem\" }",
        ),
        ("crates/carrick-linux/src/lib.rs", ""),
        (
            "crates/carrick-mem/Cargo.toml",
            "[package]\nname = \"carrick-mem\"\n[dev-dependencies]\ncarrick-model = { path = \"../carrick-model\" }",
        ),
        (
            "crates/carrick-mem/src/near.rs",
            "if wrong!(Near) {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn one() {}\n}",
        ),
        (
            "crates/carrick-mem/src/far.rs",
            "if wrong!(Far) {} // near::one is another place",
        ),
        (
            "crates/carrick-mem/src/helps.rs",
            "if wrong!(Order) || wrong!(Real) {}\n#[cfg(test)]\npub fn for_other_tests() {}",
        ),
        ("crates/carrick-mem/src/many.rs", "if wrong!(Many) {}"),
        (
            "crates/carrick-mem/src/made.rs",
            "if wrong!(Made) {}\n// as docs/new.md says\nif wrong!(Nobodys) {}",
        ),
        (
            "crates/carrick-mem/src/lib.rs",
            "mod near;\nmod far;\npub(crate) mod helps;\nmod many;\nmod made;\n#[cfg(all(\n    test,\n    unix\n))]\nmod model;\nmod deeper;",
        ),
        (
            "crates/carrick-mem/src/model/mod.rs",
            "mod threads;\n#[cfg(test)]\n#[path = \"../../../carrick-lends/tests/lent.rs\"]\n#[expect(\n    dead_code\n)]\nmod lent;",
        ),
        (
            "crates/carrick-mem/src/model/threads.rs",
            "if wrong!(Order) {}",
        ),
        ("crates/carrick-mem/src/deeper.rs", "mod down;"),
        (
            "crates/carrick-mem/src/deeper/down/mod.rs",
            "if wrong!(Order) {}",
        ),
        (
            "crates/carrick-mem/src/deeper/by_a_macro.rs",
            "if wrong!(Order) {}",
        ),
        (
            "crates/carrick-mem/src/mistakes.rs",
            "Near Far Many Order Real Lost Made Nobodys",
        ),
        (
            "crates/carrick-mem/tests/model.rs",
            "#[test]\nfn in_any_order() {\n    carrick_model::check(rules)\n}",
        ),
        (
            "crates/carrick-model/Cargo.toml",
            "[package]\nname = \"carrick-model\"",
        ),
        ("crates/carrick-model/src/lib.rs", ""),
        (
            "crates/carrick-ladder/Cargo.toml",
            "[package]\nname = \"carrick-ladder\"\n[dependencies]\ncarrick-linux = { path = \"../carrick-linux\" }",
        ),
        ("crates/carrick-ladder/src/lib.rs", ""),
        ("crates/carrick-ladder/src/folder.rs", ""),
        ("crates/carrick-ladder/src/bin/sorts.rs", "fn main() {}"),
        ("crates/carrick-ladder/kernel/rows.rs", ""),
        ("crates/carrick-ladder/tests/machine/mod.rs", ""),
        (
            "crates/carrick-ladder/tests/uses.rs",
            "use carrick_ladder::folder;\n#[test]\nfn helped() {\n    folder::go(\"hello\", include_str!(\"some.txt\"))\n}",
        ),
        (
            "crates/carrick-ladder/tests/real.rs",
            "mod machine;\n#[test]\nfn on_a_real_cpu() {\n    run(env!(\"CARGO_BIN_EXE_sorts\"), \"docs/the-design.md\")\n}",
        ),
        (
            "crates/carrick-ladder/tests/all.rs",
            "#[path = \"all/deep.rs\"]\nmod deep;\nrows! { made_by_a_macro }",
        ),
        (
            "crates/carrick-ladder/tests/all/deep.rs",
            "use carrick_ladder::{folder, programs::{Case, slice_2}};\n#[test]\nfn all_of_them() {}",
        ),
        (
            "crates/carrick-lends/Cargo.toml",
            "[package]\nname = \"carrick-lends\"",
        ),
        (
            "crates/carrick-lends/tests/lent.rs",
            "#[test]\nfn its_own() {}",
        ),
        ("third_party/empty.txt", ""),
        ("scripts/empty.txt", ""),
    ];
    fn small() -> (Folder, Vec<Test>, Tree) {
        let folder = Folder::new("reach").expect("a folder");
        for (name, text) in FILES {
            let file = folder.join(name);
            fs::create_dir_all(file.parent().expect("a folder")).expect("our own");
            fs::write(file, text).expect("our own");
        }
        let tests = tests_in(&folder).expect("they can be read");
        let tree = Tree::read(&folder).expect("they can be read");
        (folder, tests, tree)
    }
    fn change(files: &[&str]) -> Change {
        Change {
            files: files.iter().map(|&file| file.to_owned()).collect(),
            entries: BTreeSet::new(),
        }
    }

    const EACH: &[&str] = &["Near", "Far", "Many", "Order", "Real", "Made"];
    const OF_THE_LADDER: &[&str] = &["Far", "Many", "Real", "Made"];
    /// Two of them are tried whatever happens: nobody knows where they are, or where their test is.
    #[test]
    fn a_change_reaches_what_it_touches() {
        let (_folder, tests, tree) = small();
        let rule = Rule::new(&tests, &tree);
        let tried = |change: &Change| -> Vec<&str> {
            let reached = rule.reach(&ALL, change);
            let its = ALL.iter().zip(reached).filter(|(_, why)| why.is_some());
            its.map(|(mistake, _)| mistake.name.trim_start_matches("carrick_mem::"))
                .collect()
        };
        for (file, want) in [
            // The place, and the test beside it.
            ("crates/carrick-mem/src/near.rs", &["Near"][..]),
            ("crates/carrick-mem/src/far.rs", &["Far"]),
            // It has something for any test of its package.
            (
                "crates/carrick-mem/src/helps.rs",
                &["Near", "Order", "Real"],
            ),
            // A test, a part of two, and what one reads.
            ("crates/carrick-ladder/tests/uses.rs", &["Far"]),
            ("crates/carrick-ladder/tests/some.txt", &["Far"]),
            ("crates/carrick-ladder/tests/machine/mod.rs", &["Real"]),
            ("crates/carrick-ladder/tests/all.rs", &["Many", "Made"]),
            ("crates/carrick-ladder/tests/all/deep.rs", &["Many", "Made"]),
            ("crates/carrick-mem/tests/model.rs", &["Order"]),
            // This one is also in a model of carrick-mem, which names its path.
            ("crates/carrick-lends/tests/lent.rs", EACH),
            // One test names it, and another program may run them all.
            (
                "crates/carrick-ladder/programs/hello.rs",
                &["Far", "Many", "Made"],
            ),
            (
                "crates/carrick-ladder/native/x86_64/new.json",
                &["Many", "Made"],
            ),
            ("crates/carrick-ladder/calls/new.rs", &["Many", "Made"]),
            // A test reads the first document, and nobody the others. No rule may ask who does.
            ("docs/the-design.md", EACH),
            ("docs/new.md", EACH),
            ("crates/carrick-mem/NEW.md", EACH),
            ("crates/carrick-ladder/src/bin/sorts.rs", &["Real"]),
            // From here on nobody knows what the file is for. In a package only tests that can run through it count.
            ("crates/carrick-model/src/lib.rs", &["Near", "Order"]),
            ("crates/carrick-model/src/new.rs", &["Near", "Order"]),
            ("crates/carrick-ladder/src/folder.rs", OF_THE_LADDER),
            ("crates/carrick-ladder/kernel/rows.rs", OF_THE_LADDER),
            ("crates/carrick-ladder/tests/new.txt", OF_THE_LADDER),
            ("crates/carrick-ladder/Cargo.toml", OF_THE_LADDER),
            ("crates/carrick-linux/build.rs", OF_THE_LADDER),
            ("crates/carrick-mem/src/deeper/down/mod.rs", &["Order"]),
            // There is a mistake in these too, and one is only there for tests. No `mod` line says what the other one is for.
            ("crates/carrick-mem/src/model/threads.rs", EACH),
            ("crates/carrick-mem/src/deeper/by_a_macro.rs", EACH),
            // What ships, but without a mistake or a test in it.
            ("crates/carrick-mem/src/lib.rs", EACH),
            ("crates/carrick-mem/src/something.S", EACH),
            ("crates/carrick-mem/Cargo.toml", EACH),
            ("crates/carrick-new/src/lib.rs", EACH),
            ("Cargo.lock", EACH),
            ("rust-toolchain.toml", EACH),
            ("scripts/mistakes.sh", EACH),
            (".github/workflows/checks.yml", EACH),
            // These decide over all of them.
            ("crates/carrick-wire/src/lib.rs", EACH),
            ("crates/carrick-ladder/src/reach.rs", EACH),
        ] {
            let want: Vec<_> = (ALL.iter())
                .map(|mistake| mistake.name.trim_start_matches("carrick_mem::"))
                .filter(|name| want.contains(name) || ["Lost", "Nobodys"].contains(name))
                .collect();
            assert_eq!(tried(&change(&[file])), want, "after a change of {file}");
        }
        assert_eq!(tried(&change(&[])), ["Lost", "Nobodys"]);
        let mut entry = change(&["crates/carrick-mem/src/mistakes.rs"]);
        assert_eq!(tried(&entry), ["Lost", "Nobodys"], "no entry of it");
        entry.entries.insert("carrick_mem::Many".to_owned());
        assert_eq!(tried(&entry), ["Many", "Lost", "Nobodys"], "its entry");
        // The best reason counts, so that a batch can say which pull request has left it out.
        let both = change(&["Cargo.lock", "crates/carrick-mem/src/near.rs"]);
        let why = |at: usize| rule.reach(&ALL, &both).remove(at).expect("it is tried");
        assert_eq!(who_left_it_out(Some(&why(0))), None);
        let perhaps = who_left_it_out(Some(&why(1))).unwrap_or_default();
        assert!(
            perhaps.contains("Cargo.lock"),
            "nobody hears that a pull request left it out: {perhaps:?}"
        );
        // A quick run leaves out all that isn't near, also if we know why it's in reach.
        for why in [
            Why::Part("a.rs".to_owned()),
            Why::Names("a.rs".to_owned()),
            Why::Program("a.rs".to_owned()),
            Why::NoPlace,
            Why::NoTest("a".to_owned()),
        ] {
            let perhaps = who_left_it_out(Some(&why)).unwrap_or_default();
            let says = perhaps.contains(&why.to_string()) && perhaps.contains("quick run");
            assert!(
                says,
                "nobody hears that a quick run left it out: {perhaps:?}"
            )
        }
        let nobody = who_left_it_out(None).unwrap_or_default();
        assert!(nobody.starts_with("NOBODY"), "{nobody}");
    }

    /// Whoever tries only what is near a change still sees the mistakes that it brings.
    #[test]
    fn a_change_is_about_some_of_what_it_reaches() {
        let (_folder, tests, tree) = small();
        let rule = Rule::new(&tests, &tree);
        let near = |files: &[&str]| -> Vec<&str> {
            let reached = rule.reach(&ALL, &change(files));
            let its = ALL.iter().zip(reached);
            let its = its.filter(|(_, why)| why.as_ref().is_some_and(Why::is_near));
            its.map(|(mistake, _)| mistake.name).collect()
        };
        let one = ["crates/carrick-mem/src/near.rs", "Cargo.lock"];
        assert_eq!(near(&one), ["carrick_mem::Near"], "it is about these");
        let test = ["crates/carrick-ladder/tests/uses.rs"];
        assert_eq!(near(&test), ["carrick_mem::Far"]);
        for used in ["tests/some.txt", "tests/machine/mod.rs", "src/bin/sorts.rs"] {
            let used = format!("crates/carrick-ladder/{used}");
            assert_eq!(near(&[&used]), [""; 0], "a test only uses {used}");
        }
        assert_eq!(near(&["scripts/mistakes.sh"]), [""; 0]);
    }

    #[test]
    fn a_mistake_names_a_test_that_is_there() {
        let (_folder, tests, tree) = small();
        assert_eq!(
            named_in_vain(&ALL, &tests, &tree),
            ["carrick_mem::Nobodys names `carrick-mem nobody_has_it`, and there is no such test"],
            "one that a macro makes is there"
        );
        const MOVED: [Planted; 1] = [planted(
            "carrick_mem::Moved",
            &[by("carrick-mem tests::helped")],
        )];
        assert_eq!(
            named_in_vain(&MOVED, &tests, &tree),
            [
                "carrick_mem::Moved names `carrick-mem tests::helped`, and there is no such test. Is it `carrick-ladder helped`?"
            ],
            "where it is now"
        )
    }

    /// Our own files and tests.
    fn ours() -> (Vec<Test>, Tree) {
        let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        let tree = Tree::read(root).expect("our own files");
        (tests_in(root).expect("our own tests"), tree)
    }
    /// Tests that no `fn` stands for, and the file that each of them is in. Whoever goes through all tests doesn't meet these.
    const MADE_BY_A_MACRO: [(&str, &str); 4] = [
        (
            "crates/carrick-kernel/src/model/exits.rs",
            "carrick-kernel model::exits::ships::a_wait_beside_two_parents",
        ),
        (
            "crates/carrick-kernel/src/model/forks.rs",
            "carrick-kernel model::forks::ships::the_first_one_leaves",
        ),
        (
            "crates/carrick-sync/src/model/locks.rs",
            "carrick-sync model::locks::many::spinlock",
        ),
        (
            "crates/carrick-sync/src/model/objects.rs",
            "carrick-sync model::objects::many::object_granted_once",
        ),
    ];
    /// One test of each file for each package that has it: the others there are no different.
    fn one_in_each_file<'a>(rule: &Rule<'a>, tests: &'a [Test]) -> Vec<(&'a str, Notices<'a>)> {
        let mut each = BTreeMap::new();
        for test in tests {
            let package = test.name.split(' ').next();
            each.entry((file_of(test), package)).or_insert(test);
        }
        let made = MADE_BY_A_MACRO.map(|(file, test)| {
            let its = rule.notices(test);
            assert!(
                its.files.iter().any(|at| at == file),
                "{test} isn't in {file} any more"
            );
            (file, its)
        });
        (each.into_iter())
            .map(|((file, _), test)| (file, rule.notices(&test.name)))
            .chain(made)
            .collect()
    }
    /// The files whose tests are left out if this one changes.
    fn left_out<'a>(
        rule: &Rule<'a>,
        each: &[(&'a str, Notices<'a>)],
        file: &str,
    ) -> BTreeSet<&'a str> {
        let (what, file) = (rule.what(file), file.to_owned());
        let of = |is_reached: bool| {
            let its = each
                .iter()
                .filter(|(_, test)| rule.reaches(&file, &what, test).is_some() == is_reached);
            its.map(|(at, _)| *at).collect::<BTreeSet<_>>()
        };
        // Two packages may have a file, and one of them is enough.
        &of(false) - &of(true)
    }

    /// Each of these once left out what its tests notice (#5020): 16 mistakes in carrick-sync went unseen, with one line of
    /// carrick-model changed.
    #[test]
    fn a_helper_reaches_whoever_tests_with_it() {
        let (tests, tree) = ours();
        let rule = Rule::new(&tests, &tree);
        let each = one_in_each_file(&rule, &tests);
        let kernels = [
            "crates/carrick-ladder/tests/kernel_family.rs",
            "crates/carrick-ladder/tests/kernel_exec.rs",
            "crates/carrick-ladder/tests/kernel.rs",
            "crates/carrick-ladder/tests/load.rs",
            "crates/carrick-ladder/tests/code.rs",
            "crates/carrick-ladder/tests/space.rs",
        ];
        let models = MADE_BY_A_MACRO.map(|(file, _)| file);
        let beside = [
            "crates/carrick-sync/src/model/locks.rs",
            "crates/carrick-sync/src/model/objects.rs",
        ];
        let exits = ["crates/carrick-kernel/src/model/exits.rs"];
        let calls = ["crates/carrick-ladder/tests/features.rs"];
        for (file, users) in [
            ("crates/carrick-model/src/lib.rs", &models[..]),
            ("third_party/loom/src/rt/scheduler.rs", &models),
            ("third_party/loom/src/model.rs", &models),
            ("crates/carrick-bare/src/lib.rs", &kernels),
            ("crates/carrick-bare/src/host.rs", &kernels),
            ("crates/carrick-bare/guest/main.rs", &kernels),
            ("crates/carrick-ladder/kernel/load_tests.rs", &kernels),
            ("crates/carrick-ladder/kernel/code_tests.rs", &kernels),
            ("crates/carrick-ladder/kernel/row_tests/family.rs", &kernels),
            ("crates/carrick-ladder/kernel/row_tests/exec.rs", &kernels),
            ("crates/carrick-ladder/src/kernels/family.rs", &kernels),
            ("crates/carrick-ladder/src/lib.rs", &kernels),
            ("crates/carrick-ladder/tests/machine/mod.rs", &kernels),
            ("crates/carrick-ladder/calls/kill.rs", &calls),
            // A mistake is planted in it, and only a line in `lib.rs` says that it's there for tests alone.
            ("crates/carrick-sync/src/model/threads.rs", &beside),
            // Linux's own tests have it, and the core's models take it in by its path.
            ("crates/carrick-guest-linux/tests/model/family.rs", &exits),
        ] {
            assert!(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../..")
                    .join(file)
                    .exists(),
                "{file} has gone. What has its place?"
            );
            let left = left_out(&rule, &each, file);
            for user in users {
                assert!(
                    each.iter().any(|(at, _)| at == user),
                    "nobody knows a test in {user}"
                );
                assert!(
                    !left.contains(user),
                    "{file} changes, and {user} is left out"
                );
            }
        }
    }

    /// Each file of ours is known, or it reaches all that could have to do with it. Whoever names a crate in a path uses it, and
    /// that is for cargo to say too.
    #[test]
    fn every_file_is_known_or_reaches_whoever_could_use_it() {
        let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        let (tests, tree) = ours();
        let rule = Rule::new(&tests, &tree);
        let each = one_in_each_file(&rule, &tests);
        let ran = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["ls-files", "-z"])
            .output();
        let files = String::from_utf8(ran.expect("git").stdout).expect("our own names");
        for name in SHIPS {
            assert!(tree.packages.0.contains_key(name), "{name} has gone")
        }
        let known: BTreeSet<_> = files.split('\0').collect();
        let strange: Vec<_> = (tests.iter())
            .filter(|test| !known.contains(file_of(test)))
            .map(|test| &test.at)
            .collect();
        assert_eq!(strange, [""; 0], "git has no such files");
        let mut of_package: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for file in files.split('\0').filter(|file| !file.is_empty()) {
            let package = tree.packages.of_file(file).map(|(name, _)| name);
            match rule.what(file) {
                What::Anything => {}
                What::Named(_) => assert!(file.contains("/src/bin/"), "{file}"),
                What::List => assert!(file.contains("/src/mistakes"), "{file}"),
                What::Tests(programs) => {
                    assert!(file.contains("/tests/"), "{file}");
                    assert!(!programs.is_empty(), "{file}")
                }
                What::ForPrograms { runs_through } => assert!(!runs_through.is_empty(), "{file}"),
                What::Ships { .. } => {
                    let package = package.expect("a package of ours");
                    assert!(rule.ship.contains(package), "{file} doesn't ship")
                }
                What::In { package, .. } => {
                    let package = tree.packages.0.get_key_value(&package).expect("ours").0;
                    of_package.entry(package).or_default().push(file)
                }
            }
        }
        // Any one of them stands for all.
        for (package, its) in of_package {
            let left = left_out(&rule, &each, its[0]);
            let path = format!("{}::", package.replace('-', "_"));
            for user in left {
                let code = tree.files.get(user).map_or("", |its| &its.code);
                let names = words_before(code, &path);
                assert!(!names, "{} changes, and {user} is left out", its[0]);
            }
        }
    }
    /// Is this path there, and not only as the end of a longer name?
    fn words_before(code: &str, path: &str) -> bool {
        (code.match_indices(path)).any(|(at, _)| code[..at].ends_with(is_no_word))
    }

    #[test]
    fn a_line_belongs_to_its_entry() {
        let list = "\
//! What can go wrong.
carrick_wire::mistakes! {
    /// It is near.
    Near => [\"carrick-mem near::tests::one\" says \"near\"];
    /// It is far,
    /// and two tests see it.
    Far => [\"carrick-ladder helped\"
        says \"far\"];
}
";
        let of = |hunk: &str| -> Vec<String> {
            let file = "crates/carrick-mem/src/mistakes.rs";
            entries(&ALL, file, list, hunk).into_iter().collect()
        };
        for (line, name) in [
            (3, "Near"),
            (4, "Near"),
            (5, "Far"),
            (6, "Far"),
            (7, "Far"),
            (8, "Far"),
        ] {
            assert_eq!(
                of(&format!("@@ -9 +{line} @@")),
                [format!("carrick_mem::{name}")],
                "line {line}"
            );
        }
        assert_eq!(
            of("@@ -4,0 +4,2 @@\n+x\n@@ -9,3 +8,0 @@"),
            ["carrick_mem::Far", "carrick_mem::Near"]
        );
        // Before the first one, or nobody knows where: that is for all of the crate.
        for hunk in ["@@ -1 +1 @@", "@@ -1 +99 @@", "@@ what? @@"] {
            assert_eq!(of(hunk).len(), ALL.len(), "{hunk}");
        }
        assert_eq!(of(""), [""; 0]);
    }

    #[test]
    fn git_says_what_has_changed() {
        let folder = Folder::new("reach").expect("a folder");
        let git = |args: &[&str]| {
            let mut git = Command::new("git");
            git.arg("-C")
                .arg(&*folder)
                .args(["-c", "user.name=x", "-c", "user.email=x"]);
            let ran = git.args(args).output().expect("git");
            assert!(ran.status.success(), "{args:?}: {ran:?}");
        };
        let write = |name: &str, text: &str| {
            let file = folder.join(name);
            fs::create_dir_all(file.parent().expect("a folder")).expect("our own");
            fs::write(file, text).expect("our own")
        };
        let list = "crates/carrick-mem/src/mistakes.rs";
        let entry = |name: &str, says: &str| format!("{name} => [\"a b\" says {says:?}];\n");
        write(list, &(entry("Near", "a") + &entry("Far", "b")));
        write("old name.txt", "the same text\n");
        git(&["init", "-q", "-b", "main"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "one"]);
        git(&["checkout", "-q", "-b", "branch"]);
        git(&["mv", "old name.txt", "new name.txt"]);
        git(&["commit", "-q", "-m", "two"]);
        // Somebody else's, after the two parted.
        git(&["checkout", "-q", "main"]);
        write("theirs.txt", "");
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "three"]);
        git(&["checkout", "-q", "branch"]);
        // And these nobody has committed.
        write(list, &(entry("Near", "a") + &entry("Far", "c")));
        write("new.rs", "");
        let change = Change::since("main", &folder, &ALL).expect("git knows it");
        let files: Vec<_> = change.files.iter().map(String::as_str).collect();
        assert_eq!(files, [list, "new name.txt", "new.rs", "old name.txt"]);
        assert_eq!(Vec::from_iter(change.entries), ["carrick_mem::Far"]);
        for unknown in ["nobody", "--all"] {
            assert!(Change::since(unknown, &folder, &ALL).is_err(), "{unknown}");
        }
    }

    /// The runner says these names to a test that tries only some of each case, and all of a case that is alone.
    #[test]
    fn a_change_of_facts_names_its_program() {
        let facts = "crates/carrick-ladder/programs/facts";
        let change = change(&[
            &format!("{facts}/one_position.rs"),
            &format!("{facts}/again.rs"),
            "crates/carrick-ladder/programs/wait4.rs",
            "crates/carrick-ladder/programs/wait4.aarch64",
            "crates/carrick-ladder/programs/shared.rs",
            "crates/carrick-ladder/programs/forks.x86_64",
            "crates/carrick-ladder/src/facts.rs",
            "docs/facts/hello.rs",
        ]);
        let mut programs = change.programs();
        programs.sort();
        assert_eq!(
            programs,
            ["again", "one_position", "wait4"],
            "who has changed"
        );
    }

    /// Its cases would run alone for many minutes, and each of them does what it did before.
    #[test]
    fn another_comment_is_no_other_program() {
        let source = "crates/carrick-ladder/programs/wait4.rs";
        let same = change(&[source]).programs();
        assert_eq!(same, [""; 0], "its bytes are the same");
        for cpu in ["x86_64", "aarch64"] {
            let its = format!("crates/carrick-ladder/programs/wait4.{cpu}");
            assert_eq!(change(&[source, &its]).programs(), ["wait4"], "{cpu}")
        }
        // This one is in an archive.
        let source = "crates/carrick-ladder/programs/std/src/bin/forkfpreclaim.rs";
        let archive = "crates/carrick-ladder/programs/std-slice4.x86_64.tar.xz";
        assert_eq!(change(&[source]).programs(), [""; 0]);
        assert_eq!(change(&[archive]).programs(), [""; 0]);
        assert_eq!(change(&[source, archive]).programs(), ["forkfpreclaim"]);
    }

    /// The runner runs a test only for its mistakes. If all of those are left out, one that runs nowhere else has to run all the same.
    #[test]
    fn a_test_that_only_a_planted_build_runs_isnt_left_alone() {
        let folder = Folder::new("reach").expect("a folder");
        let file = folder.join("crates/carrick-ladder/tests/uses.rs");
        fs::create_dir_all(file.parent().expect("a folder")).expect("our own");
        let only = "#[test]\n#[cfg_attr(not(carrick_planted), ignore = \"x\")]\n";
        let text =
            format!("{only}fn helped() {{}}\n{only}fn another() {{}}\n#[test]\nfn always() {{}}\n");
        fs::write(file, text).expect("our own");
        let tests = tests_in(&folder).expect("they can be read");
        const ALL: [Planted; 4] = [
            planted("a::One", &[by("carrick-ladder helped")]),
            planted(
                "a::Two",
                &[by("carrick-ladder helped"), by("carrick-ladder always")],
            ),
            planted("a::Three", &[by("carrick-ladder another")]),
            planted("a::Four", &[by("carrick-ladder another")]),
        ];
        let (tried, left) = (Some(Why::Entry), None);
        let alone =
            |reached: [&Option<Why>; 4]| left_alone(&ALL, &reached.map(Clone::clone), &tests);
        assert_eq!(
            alone([&left; 4]),
            ["carrick-ladder another", "carrick-ladder helped"]
        );
        assert_eq!(
            alone([&left, &tried, &left, &left]),
            ["carrick-ladder another"]
        );
        assert_eq!(alone([&tried; 4]), [""; 0]);
    }

    #[test]
    fn whoever_asks_is_understood_or_refused() {
        let read = |args: &str| Asked::read(args.split_whitespace().map(str::to_owned));
        let some = |text: &str| Some(text.to_owned());
        assert_eq!(read(""), Ok(Asked::default()));
        let part = Asked {
            what: some("1/2"),
            since: some("HEAD^1"),
            ..Asked::default()
        };
        assert_eq!(read("1/2 --since HEAD^1"), Ok(part.clone()));
        let all = Asked {
            all: true,
            ..part.clone()
        };
        assert_eq!(read("--since HEAD^1 1/2 --all"), Ok(all));
        let near = Asked { near: true, ..part };
        assert_eq!(read("1/2 --near --since HEAD^1"), Ok(near));
        for wrong in [
            "--since",
            "--all",
            "1/2 2/2",
            "--sinc x",
            "miri --since x",
            "--near",
            "--since x --near --all",
            "soft-arm64",
            "soft-arm64 1/8",
            "0/8",
        ] {
            assert!(read(wrong).is_err(), "{wrong:?}");
        }
        for known in ["list", "miri", "aarch64-linux", "core"] {
            assert_eq!(read(known).map(|asked| asked.what), Ok(some(known)))
        }
    }

    /// No mistake: error-message quality on a missing or unreadable workspace folder.
    #[test]
    fn tree_read_names_the_unreadable_path() {
        let missing = crate::folder::Folder::new("reach-missing").expect("a folder");
        let err = match Tree::read(&missing) {
            Ok(_) => panic!("an empty folder lacks crates/third_party/scripts"),
            Err(err) => err,
        };
        let msg = err.to_string();
        assert!(
            msg.contains(&missing.display().to_string()),
            "error should name the missing folder, got: {msg}"
        );
    }
}

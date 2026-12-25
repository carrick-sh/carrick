//! Which planted mistakes a change can reach. A pull request tries only those (`scripts/mistakes.sh --since`), and a batch and the
//! night try all of them.
//!
//! A mistake is tried if the file that it's planted in has changed, or a file with a test that has to notice it. A test's file also
//! counts as changed if it names something that has: a module of the tests' own, a file that it reads, or a program. Whatever
//! can't be placed is tried. So is everything, if a file has changed that decides over all of them.
//!
//! **What it can't see:** a change can make another file of the same crate notice less. Then the batch says so, and that the pull
//! request had left the mistake out (#5011).

use crate::sources::Test;
use carrick_wire::{Planted, wrong};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs, io,
    path::Path,
    process::Command,
};

/// A path from the root of the repository, as git writes it.
type File = String;

/// All our Rust files, but for the programs that we run.
pub struct Tree {
    files: BTreeMap<File, Source>,
    /// Where each word is that could be the name of a mistake, but for the lists.
    places: BTreeMap<String, BTreeSet<File>>,
}
/// What a file names, in its code and not in its comments.
struct Source {
    code: String,
    words: BTreeSet<String>,
    /// `a` for each `a::b` and `mod a`.
    modules: BTreeSet<String>,
    /// `a` for each `"a"`.
    texts: BTreeSet<String>,
}
impl Source {
    fn of(text: &str) -> Source {
        let code = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"));
        let code: String = code.flat_map(|line| [line, "\n"]).collect();
        fn all<'a>(words: impl Iterator<Item = &'a str>) -> BTreeSet<String> {
            words.map(str::to_owned).collect()
        }
        let paths = code.match_indices("::");
        let paths = paths.filter_map(|(at, _)| code[..at].rsplit(is_no_word).next());
        let declared = code
            .split("mod ")
            .skip(1)
            .filter_map(|rest| words(rest).next());
        Source {
            words: all(words(&code)),
            modules: all(paths.chain(declared)),
            texts: all(code.split('"').skip(1)),
            code,
        }
    }
}
impl Tree {
    /// # Errors
    /// If a file can't be read.
    pub fn read(root: &Path) -> io::Result<Tree> {
        let mut all = BTreeMap::new();
        let mut folders: Vec<_> = ["crates", "third_party", "scripts"]
            .map(|folder| root.join(folder))
            .into();
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(&folder)? {
                let path = entry?.path();
                let name = path.strip_prefix(root).unwrap_or(&path);
                let Some(name) = name.to_str().map(|name| name.replace('\\', "/")) else {
                    continue;
                };
                if path.is_dir() {
                    if !name.ends_with("/target") && name != PROGRAMS {
                        folders.push(path)
                    }
                } else if name.ends_with(".rs") {
                    all.insert(name, fs::read_to_string(&path)?);
                }
            }
        }
        Ok(Tree::of(all))
    }
    pub fn of(files: BTreeMap<File, String>) -> Tree {
        let mut places: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        for (file, text) in files.iter().filter(|(file, _)| !is_a_list(file)) {
            for word in words(text).filter(|word| word.starts_with(char::is_uppercase)) {
                let its = places.entry(word.to_owned()).or_default();
                its.insert(file.clone());
            }
        }
        let files = files
            .into_iter()
            .map(|(name, text)| (name, Source::of(&text)));
        Tree {
            files: files.collect(),
            places,
        }
    }
    /// The files of a test that no `fn` stands for. Whatever makes it has its name.
    fn made_by_a_macro(&self, test: &str) -> Vec<File> {
        let (package, path) = test.split_once(' ').unwrap_or(("", test));
        let name = path.rsplit("::").next().unwrap_or(path);
        let is_here = |file: &str| {
            let package_of = package_of(file).map(|its| its.trim_end_matches('/'));
            package_of.is_some_and(|its| its.ends_with(&format!("/{package}"))) && !is_a_list(file)
        };
        self.that(|file, its| is_here(file) && its.words.contains(name))
            .collect()
    }
    fn that<'a>(
        &'a self,
        is_one: impl Fn(&File, &Source) -> bool + 'a,
    ) -> impl Iterator<Item = File> + 'a {
        let all = (self.files.iter()).filter(move |(name, its)| is_one(name, its));
        all.map(|(name, _)| name.clone())
    }
}

const LADDER: &str = "crates/carrick-ladder/";
const PROGRAMS: &str = "crates/carrick-ladder/programs";
/// What we know of programs, in the ladder's folder: they themselves, their facts and records, and which calls they need. All lists
/// of programs come from `src/facts.rs`.
const OF_PROGRAMS: [&str; 5] = ["programs/", "native/", "calls/", "images/", "src/facts.rs"];
/// A test that says one of these runs them all.
const ALL_PROGRAMS: [&str; 4] = ["slice_2", "recorded", "SLICES", "asked_of_linux"];
/// Crates that are only there for tests. Whoever changes one of their modules changes each test that uses it.
const FOR_TESTS: [&str; 2] = [LADDER, "crates/carrick-bare/"];
/// Whatever begins like this decides over all mistakes, or over all code.
const DECIDES: [&str; 9] = [
    ".cargo/",
    ".github/",
    "crates/carrick-ladder/src/bin/mistakes.rs",
    "crates/carrick-ladder/src/lanes.rs",
    "crates/carrick-ladder/src/plant.rs",
    "crates/carrick-ladder/src/reach.rs",
    "crates/carrick-ladder/src/sources.rs",
    "crates/carrick-wire/",
    "scripts/",
];

/// What has changed.
#[derive(Debug, Default)]
pub struct Change {
    pub files: BTreeSet<File>,
    /// The mistakes whose entry in a list has: `crate_name::Name`.
    pub entries: BTreeSet<String>,
}

impl Change {
    /// What this tree has and `commit` hadn't when the two parted, committed or not.
    ///
    /// # Errors
    /// If git doesn't know that commit, or has too little of the history.
    pub fn since(commit: &str, root: &Path, all: &[Planted]) -> Result<Change, String> {
        let git = |args: &[&str]| {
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
        };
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
}

/// Why a mistake is tried.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Why {
    /// This file decides over all of them.
    Everything(File),
    /// Its entry has changed, with the words that its test has to say.
    Entry,
    /// It's planted in this file.
    Place(File),
    /// A test that has to notice it is in this file, or this file is one that such a test names.
    Test(File),
    /// Nobody finds where it's planted.
    NoPlace,
    /// Nobody finds this test: a macro may have made it.
    NoTest(String),
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Why::Everything(file) => write!(f, "{file} decides over all of them"),
            Why::Entry => write!(f, "its entry has changed"),
            Why::Place(file) => write!(f, "it's planted in {file}"),
            Why::Test(file) => write!(
                f,
                "its test is in {file}, and that has changed or uses what has"
            ),
            Why::NoPlace => write!(f, "nobody finds where it's planted"),
            Why::NoTest(test) => write!(f, "nobody finds the source of `{test}`"),
        }
    }
}

/// Why each of these mistakes is tried, or `None` if the change can't reach it.
pub fn reach(all: &[Planted], tests: &[Test], tree: &Tree, change: &Change) -> Vec<Option<Why>> {
    let everything = change.files.iter().find(|file| decides(file, tree));
    if let Some(file) = everything {
        return vec![Some(Why::Everything(file.clone())); all.len()];
    }
    let changed = with_users(tree, change);
    let mut files: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for test in tests {
        let file = test
            .at
            .rsplit_once(':')
            .map_or(&test.at[..], |(file, _)| file);
        files.entry(&test.name).or_default().push(file)
    }
    let of = |mistake: &Planted| {
        if change.entries.contains(mistake.name) {
            return Some(Why::Entry);
        }
        let name = mistake.name.rsplit("::").next().unwrap_or(mistake.name);
        let Some(its) = tree.places.get(name) else {
            return Some(Why::NoPlace);
        };
        if let Some(place) = its.iter().find(|file| changed.contains(*file)) {
            return Some(Why::Place(place.clone()));
        }
        for witness in mistake.tests {
            let its: Vec<File> = match files.get(witness.test) {
                Some(its) => its.iter().map(|&file| file.to_owned()).collect(),
                None => tree.made_by_a_macro(witness.test),
            };
            if its.is_empty() {
                return Some(Why::NoTest(witness.test.to_owned()));
            }
            if let Some(file) = its.into_iter().find(|file| changed.contains(file))
                && !wrong!(ATestsFileDoesntCount)
            {
                return Some(Why::Test(file));
            }
        }
        None
    };
    all.iter().map(of).collect()
}

fn is_a_list(file: &str) -> bool {
    file.ends_with("/src/mistakes.rs") || file.contains("/src/mistakes/")
}
/// `crates/carrick-mem/` for each file in there.
fn package_of(file: &str) -> Option<&str> {
    let mut slashes = file.match_indices('/').map(|(at, _)| at);
    let (_, end) = (slashes.next()?, slashes.next()?);
    let is_ours = file.starts_with("crates/") || file.starts_with("third_party/");
    is_ours.then(|| &file[..=end])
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
/// A document counts only for whoever reads it.
fn is_a_document(file: &str) -> bool {
    file.starts_with("docs/") || file.ends_with(".md")
}
fn decides(file: &str, tree: &Tree) -> bool {
    if DECIDES.iter().any(|begin| file.starts_with(begin)) {
        return !wrong!(NothingDecides);
    }
    // At the root: the workspace, the lock file, the toolchain, and whatever else comes there.
    package_of(file).is_none() && !is_a_document(file) && !tree.files.contains_key(file)
}

/// The files that have changed, and all that name one of them in a way that makes them another test.
fn with_users(tree: &Tree, change: &Change) -> BTreeSet<File> {
    let mut all = change.files.clone();
    for file in &change.files {
        let of_ladder = file.strip_prefix(LADDER);
        let package = package_of(file).unwrap_or(file);
        let uses_it = |at: &str, its: &Source| at != file && its.modules.contains(stem(file));
        if of_ladder.is_some_and(|file| OF_PROGRAMS.iter().any(|begin| file.starts_with(begin)))
            && !is_a_document(file)
        {
            all.extend(tree.that(|at, its| {
                let runs_all = ALL_PROGRAMS.iter().any(|word| its.words.contains(*word));
                at.contains("/tests/") && runs_all || its.texts.contains(stem(file))
            }));
        } else if !file.ends_with(".rs") {
            let users: Vec<_> = tree.that(|_, its| its.code.contains(base(file))).collect();
            // Something in a crate that nobody names could be for all of it.
            if users.is_empty() && !is_a_document(file) || base(file) == "Cargo.toml" {
                all.extend(tree.that(|at, _| at.starts_with(package)))
            }
            all.extend(users)
        } else if base(file) == "build.rs" || file.starts_with(&format!("{package}build/")) {
            all.extend(tree.that(|at, _| at.starts_with(package)))
        } else if FOR_TESTS.contains(&package) && !is_a_list(file) {
            all.extend(tree.that(|at, its| {
                (at.starts_with(package) || at.contains("/tests/")) && uses_it(at, its)
            }))
        } else if file.contains("/tests/") {
            let tests = format!("{package}tests/");
            all.extend(tree.that(|at, its| at.starts_with(&tests) && uses_it(at, its)))
        }
        // `tests/native.rs` has its modules in `tests/native/`, and they use what it has.
        if let Some(whole) = file.strip_suffix(".rs")
            && file == &format!("{package}tests/{}", base(file))
        {
            let folder = format!("{whole}/");
            all.extend(tree.that(|at, _| at.starts_with(&folder)))
        }
    }
    all
}
fn is_no_word(c: char) -> bool {
    !c.is_alphanumeric() && c != '_'
}
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(is_no_word).filter(|word| !word.is_empty())
}

/// The mistakes of `list`, a file of ours, whose entries `diff` changes. That is what `git diff --unified=0` says about this file.
/// A line before the first entry counts for all of them.
pub fn entries(all: &[Planted], file: &str, list: &str, diff: &str) -> BTreeSet<String> {
    let krate = package_of(file).map_or("", |its| {
        its.trim_end_matches('/').rsplit('/').next().unwrap_or("")
    });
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
                _ if asked.what.is_none() && !arg.starts_with('-') => asked.what = Some(arg),
                _ => return Err(format!("what is {arg:?}?")),
            }
        }
        if asked.all && asked.since.is_none() {
            return Err("without --since it's always all of them".to_owned());
        }
        if asked.what.as_deref() == Some("miri") && asked.since.is_some() {
            return Err("`miri` has only a few, and always tries them all".to_owned());
        }
        Ok(asked)
    }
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
            only_waits: None,
        }
    }
    const fn by(test: &'static str) -> Witness {
        Witness { test, says: "" }
    }
    const ALL: [Planted; 6] = [
        planted("carrick_mem::Near", &[by("carrick-mem near::tests::one")]),
        planted("carrick_mem::Far", &[by("carrick-ladder helped")]),
        planted(
            "carrick_mem::Many",
            &[by("carrick-ladder deep::all_of_them")],
        ),
        planted("carrick_mem::Lost", &[by("carrick-ladder helped")]),
        planted("carrick_mem::Made", &[by("carrick-ladder made_by_a_macro")]),
        planted("carrick_mem::Nobodys", &[by("carrick-mem nobody_has_it")]),
    ];
    const FILES: [(&str, &str); 11] = [
        (
            "crates/carrick-mem/src/near.rs",
            "if wrong!(Near) {}\nmod tests {\n    #[test]\n    fn one() {}\n}",
        ),
        (
            "crates/carrick-mem/src/far.rs",
            "if wrong!(Far) {} // near::one is another place",
        ),
        ("crates/carrick-mem/src/many.rs", "if wrong!(Many) {}"),
        (
            "crates/carrick-mem/src/made.rs",
            "if wrong!(Made) {}\n// as docs/new.md says\nif wrong!(Nobodys) {}",
        ),
        ("crates/carrick-mem/src/lib.rs", "mod near;\nmod far;"),
        (
            "crates/carrick-mem/src/mistakes.rs",
            "Near Far Many Lost Made Nobodys",
        ),
        ("crates/carrick-ladder/src/lib.rs", ""),
        ("crates/carrick-ladder/src/helper.rs", ""),
        (
            "crates/carrick-ladder/tests/uses.rs",
            "use carrick_ladder::helper;\n#[test]\nfn helped() {\n    helper::go(\"hello\", include_str!(\"some.txt\"))\n}",
        ),
        (
            "crates/carrick-ladder/tests/all.rs",
            "#[path = \"all/deep.rs\"]\nmod deep;\nrows! { made_by_a_macro }",
        ),
        (
            "crates/carrick-ladder/tests/all/deep.rs",
            "#[test]\nfn all_of_them() {\n    slice_2(arch)\n}",
        ),
    ];
    fn small() -> (Folder, Vec<Test>, Tree) {
        let folder = Folder::new("reach").expect("a folder");
        for (name, text) in FILES {
            let file = folder.join(name);
            fs::create_dir_all(file.parent().expect("a folder")).expect("our own");
            fs::write(file, text).expect("our own");
        }
        for empty in ["third_party", "scripts"] {
            fs::create_dir(folder.join(empty)).expect("our own")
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

    const EACH: &[&str] = &["Near", "Far", "Many", "Made"];
    /// Two of them are tried whatever happens: nobody knows where they are, or where their test is.
    #[test]
    fn a_change_reaches_what_it_touches() {
        let (_folder, tests, tree) = small();
        let tried = |change: &Change| -> Vec<&str> {
            let reached = reach(&ALL, &tests, &tree, change);
            let its = ALL.iter().zip(reached).filter(|(_, why)| why.is_some());
            its.map(|(mistake, _)| mistake.name.trim_start_matches("carrick_mem::"))
                .collect()
        };
        for (file, want) in [
            // The place, and the test beside it.
            ("crates/carrick-mem/src/near.rs", &["Near"][..]),
            ("crates/carrick-mem/src/far.rs", &["Far"]),
            // A test, and what it uses: a module of the tests' own, a program, a text.
            ("crates/carrick-ladder/tests/uses.rs", &["Far"]),
            ("crates/carrick-ladder/src/helper.rs", &["Far"]),
            ("crates/carrick-ladder/tests/some.txt", &["Far"]),
            ("crates/carrick-ladder/programs/hello.rs", &["Far", "Many"]),
            // Nobody names this one, but there is a test that runs them all.
            ("crates/carrick-ladder/native/x86_64/new.json", &["Many"]),
            ("crates/carrick-ladder/programs/facts/new.rs", &["Many"]),
            // All lists of programs come from it.
            ("crates/carrick-ladder/src/facts.rs", &["Many"]),
            ("crates/carrick-ladder/tests/all.rs", &["Many", "Made"]),
            // For a whole crate.
            ("crates/carrick-mem/Cargo.toml", EACH),
            ("crates/carrick-mem/build.rs", EACH),
            ("crates/carrick-mem/src/something.S", EACH),
            // Nobody reads it.
            ("docs/new.md", &[]),
            ("crates/carrick-mem/README.md", &[]),
            // The product's own modules don't count for each other. A batch tries all of them.
            ("crates/carrick-mem/src/new.rs", &[]),
            // These decide over all of them.
            ("Cargo.lock", EACH),
            ("rust-toolchain.toml", EACH),
            ("scripts/mistakes.sh", EACH),
            (".github/workflows/checks.yml", EACH),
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
    }

    /// In our own tree, for the first mistake in each crate.
    #[test]
    fn it_finds_what_is_planted_in_each_crate() {
        let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        let tree = Tree::read(root).expect("our own files");
        let mut crates = BTreeMap::new();
        for (file, text) in &tree.files {
            let hook = (text.code)
                .split("wrong!(")
                .nth(1)
                .and_then(|rest| rest.split_once(')'));
            if let (Some((name, _)), Some(package)) = (hook, package_of(file))
                && name.starts_with(char::is_uppercase)
                && !is_a_list(file)
            {
                crates.entry(package).or_insert((file, name));
            }
        }
        assert!(crates.len() > 1, "{crates:?}");
        for (file, name) in crates.into_values() {
            let one = [planted(format!("a_crate::{name}").leak(), &[])];
            let after = |file: &str| reach(&one, &[], &tree, &change(&[file])).remove(0);
            assert!(
                after(file).is_some(),
                "{file} has changed, and nobody tries {name}"
            );
            assert_eq!(after("docs/new.md"), None, "{name} in {file}");
        }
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
            all: false,
        };
        assert_eq!(read("1/2 --since HEAD^1"), Ok(part.clone()));
        assert_eq!(
            read("--since HEAD^1 1/2 --all"),
            Ok(Asked { all: true, ..part })
        );
        for wrong in ["--since", "--all", "1/2 2/2", "--sinc x", "miri --since x"] {
            assert!(read(wrong).is_err(), "{wrong:?}");
        }
    }
}

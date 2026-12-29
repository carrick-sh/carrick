//! What of the core still names Linux. Each personality can be built, tested and left out on its own, so the core has to do without any,
//! in its tests too.
//!
//! **A crate is the core's unless it says otherwise by its name:** whatever has `linux` in it is Linux's, and the runner and the image
//! store are neither. So a new crate is the core's from its first day.
//!
//! It reads what a file does, and not its comments: a hint at who uses something needs nobody.
//!
//! **Who uses the runner uses Linux,** so the core may not name that either, but in its lists of mistakes. They say which test notices
//! something, and many of those tests are the runner's. **So this doesn't show that the core is tested without Linux:** some of its
//! mistakes are noticed only by a test that runs a Linux program.
use carrick_wire::wrong;
use std::{collections::BTreeSet, fs, io, path::Path};

/// They stand on the core and on Linux.
const BESIDE: [&str; 2] = [RUNNER, "carrick-oci"];
const RUNNER: &str = "carrick-ladder";

/// A file of the core that names a crate of Linux's, and why it still does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Left {
    pub file: &'static str,
    pub why: &'static str,
}
const fn left(file: &'static str, why: &'static str) -> Left {
    Left { file, why }
}
/// It has the names of tests that notice something, and builds none of them.
const A_LIST: &str = "a list of mistakes: a test of Linux's notices some of them";
/// It tries what Linux makes of the core's news, and is on its way to Linux's own tests.
const LINUXS: &str = "a model of a rule of Linux's";
/// All that is left (#5337). A line goes with the last name in its file, or the test is red. Nothing but a reviewer stops a new line. It
/// is right only if what a file on the list does has moved to another file, and never for something that the core didn't do before.
pub const LEFT: &[Left] = &[
    left(
        "crates/carrick-kernel/Cargo.toml",
        "for the models that are Linux's",
    ),
    left("crates/carrick-kernel/src/mistakes/process.rs", A_LIST),
    left("crates/carrick-kernel/src/mistakes/stream.rs", A_LIST),
    left("crates/carrick-kernel/src/mistakes/thread.rs", A_LIST),
    left("crates/carrick-kernel/src/mistakes/worked.rs", A_LIST),
    left("crates/carrick-kernel/src/model/exits.rs", LINUXS),
    left(
        "crates/carrick-kernel/src/model/futexes.rs",
        "it runs the table of sleepers, which is Linux's file",
    ),
    left(
        "crates/carrick-kernel/src/model/mod.rs",
        "it takes in files of Linux's for these models",
    ),
    left("crates/carrick-kernel/src/model/sleeps.rs", LINUXS),
    left("crates/carrick-mem/src/mistakes.rs", A_LIST),
    left("crates/carrick-wire/src/mistakes.rs", A_LIST),
];

fn is_linuxs(krate: &str) -> bool {
    krate.split('-').any(|word| word == "linux")
}
/// The crates of the workspace, by their folders.
#[derive(Debug)]
pub struct Crates {
    /// Each with its folder, from the root on.
    core: Vec<(String, String)>,
    linuxs: BTreeSet<String>,
}
impl Crates {
    fn of(all: impl IntoIterator<Item = (String, String)>) -> Crates {
        let (linuxs, others): (Vec<_>, Vec<_>) =
            all.into_iter().partition(|(name, _)| is_linuxs(name));
        let mut linuxs: BTreeSet<_> = linuxs.into_iter().map(|(name, _)| name).collect();
        // Whoever uses that one uses Linux.
        linuxs.insert("carrick-oci".to_owned());
        let is_the_cores = |(name, _): &(String, String)| {
            !BESIDE.contains(&&name[..]) || wrong!(WhateverIsntLinuxsIsTheCores)
        };
        Crates {
            core: others.into_iter().filter(is_the_cores).collect(),
            linuxs,
        }
    }
    /// # Errors
    /// If a folder can't be read.
    pub fn read(root: &Path) -> io::Result<Crates> {
        let mut all = Vec::new();
        for folder in ["crates", "third_party"] {
            for entry in fs::read_dir(root.join(folder))? {
                let entry = entry?;
                if entry.path().join("Cargo.toml").exists() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    all.push((name.clone(), format!("{folder}/{name}")))
                }
            }
        }
        Ok(Crates::of(all))
    }
    /// Which crate of Linux's this text names, or the runner, but for its comments. A list of mistakes may name the runner. Rust writes a
    /// name with `_`, and cargo with `-`.
    pub fn named_in(&self, file: &str, text: &str) -> Option<&str> {
        let may_name_the_runner =
            file.ends_with("/src/mistakes.rs") || file.contains("/src/mistakes/");
        let is_a_comment = |line: &&str| ["//", "#"].iter().any(|it| starts(line, it));
        let of_a_name = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        text.lines()
            .filter(|line| !is_a_comment(line))
            .flat_map(|line| line.split(|c| !of_a_name(c)))
            .find_map(|word| {
                let word = if wrong!(OneSpellingIsEnough) {
                    word.to_owned()
                } else {
                    word.replace('_', "-")
                };
                let is_the_runner =
                    word == RUNNER && !may_name_the_runner && !wrong!(TheCoreMayUseTheRunner);
                let linuxs = self.linuxs.get(&word).map(|it| &it[..]);
                linuxs.or(is_the_runner.then_some(RUNNER))
            })
    }
    /// The files of the core that name Linux, sorted.
    ///
    /// # Errors
    /// If one of them can't be read.
    pub fn names_linux(&self, root: &Path) -> io::Result<BTreeSet<String>> {
        self.files(root, |name, text| self.named_in(name, text).is_some())
    }
    /// The files of the core in which something hangs on the feature `model`, sorted. See [`asks_for_the_models`].
    ///
    /// # Errors
    /// If one of them can't be read.
    pub fn ask_for_the_models(&self, root: &Path) -> io::Result<BTreeSet<String>> {
        self.files(root, asks_for_the_models)
    }
    /// The core's files that are so, by name and text.
    fn files(
        &self,
        root: &Path,
        is_so: impl Fn(&str, &str) -> bool,
    ) -> io::Result<BTreeSet<String>> {
        let mut all = BTreeSet::new();
        let mut next: Vec<_> = self.core.iter().map(|(_, folder)| folder.clone()).collect();
        while let Some(folder) = next.pop() {
            for entry in fs::read_dir(root.join(&folder))? {
                let entry = entry?;
                let name = format!("{folder}/{}", entry.file_name().to_string_lossy());
                if entry.file_type()?.is_dir() {
                    if entry.file_name() != "target" {
                        next.push(name)
                    }
                    continue;
                }
                // Some are no text, such as a program that a test runs.
                let bytes = fs::read(entry.path())?;
                if is_so(&name, &String::from_utf8_lossy(&bytes)) {
                    all.insert(name);
                }
            }
        }
        Ok(all)
    }
}
/// Whether something in this file of the core hangs on the feature `model`, but for what brings the models in.
///
/// Cargo builds a crate once for all that it is asked for, with each feature that any of them wants. So a feature may add the models, and
/// change nothing that others run: they would test another kernel than the one that ships (#5442). What is different for a model, its
/// machine says, as with `Sys::TOLD_AT_ONCE`.
pub fn asks_for_the_models(file: &str, text: &str) -> bool {
    /// The standard library, which the models' machine needs, and the models.
    const BRINGS_THEM: [&str; 2] = [
        "#![cfg_attr(not(any(test,feature=\"model\")),no_std)]",
        "#[cfg(any(test,feature=\"model\"))]#[doc(hidden)]pubmodmodel;",
    ];
    if !file.ends_with(".rs") || file.starts_with("crates/carrick-kernel/src/model/") {
        return false;
    }
    let code = text
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"));
    let mut code: String = code.flat_map(str::split_whitespace).collect();
    if file == "crates/carrick-kernel/src/lib.rs" {
        for brings in BRINGS_THEM {
            code = code.replacen(brings, "", 1)
        }
    }
    if wrong!(OnlyAnAttributeAsks) {
        code = code.replace("cfg!(any(test,feature=\"model\"))", "")
    }
    code.contains("feature=\"model\"")
}
/// An attribute begins with `#` too, and one with a path in it can name a crate.
fn starts(line: &str, comment: &str) -> bool {
    let line = line.trim_start();
    line.starts_with(comment) && !line.starts_with("#[") && !line.starts_with("#![")
}
/// What is wrong with the list, in words for whoever has to mend it.
pub fn differs(found: &BTreeSet<String>, left: &[Left]) -> Vec<String> {
    let is_on_it = |file: &&String| left.iter().any(|left| left.file == *file);
    let new = found.iter().filter(|file| !is_on_it(file));
    let mut all: Vec<_> = new
        .map(|file| format!("{file} is the core's, and names a crate of Linux's, or the runner"))
        .collect();
    let is_done = |left: &&Left| !found.contains(left.file) && !wrong!(AStaleLineStays);
    all.extend((left.iter().filter(is_done)).map(|left| {
        format!(
            "{} names no crate of Linux's any more: take it off the list",
            left.file
        )
    }));
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn some() -> Crates {
        let names = [
            "carrick-kernel",
            "carrick-guest-linux",
            "carrick-linux-abi",
            "carrick-ladder",
            "carrick-oci",
            "carrick-new",
        ];
        Crates::of(names.map(|name| (name.to_owned(), format!("crates/{name}"))))
    }
    #[test]
    fn a_new_crate_is_the_cores() {
        let core: Vec<_> = some().core.into_iter().map(|(name, _)| name).collect();
        assert_eq!(core, ["carrick-kernel", "carrick-new"], "whose is what");
    }
    #[test]
    fn each_way_to_name_linux_is_seen() {
        for (text, who) in [
            ("use carrick_linux_abi::Pid;", Some("carrick-linux-abi")),
            (
                "#[path = \"../../../carrick-guest-linux/src/family.rs\"]",
                Some("carrick-guest-linux"),
            ),
            (
                "carrick-linux-abi.workspace = true",
                Some("carrick-linux-abi"),
            ),
            (
                "    x => [\"carrick-guest-linux a::b\"];",
                Some("carrick-guest-linux"),
            ),
            ("carrick-oci = \"1\"", Some("carrick-oci")),
            ("    /// As in `carrick-guest-linux`.", None),
            ("# carrick-linux-abi is for the tests", None),
            ("cfg!(target_os = \"linux\")", None),
            ("use carrick_kernel::Kernel;", None),
        ] {
            let file = "crates/carrick-new/src/lib.rs";
            assert_eq!(some().named_in(file, text), who, "whom this names: {text}")
        }
    }
    #[test]
    fn only_a_list_of_mistakes_names_the_runner() {
        let test = "    x => [\"carrick-ladder a::b\"];";
        for (file, text, who) in [
            (
                "crates/carrick-new/src/lib.rs",
                "use carrick_ladder::run;",
                Some(RUNNER),
            ),
            (
                "crates/carrick-new/Cargo.toml",
                "carrick-ladder.workspace = true",
                Some(RUNNER),
            ),
            ("crates/carrick-new/src/mistakes.rs", test, None),
            ("crates/carrick-new/src/mistakes/one.rs", test, None),
            (
                "crates/carrick-new/src/mistakes.rs",
                "use carrick_linux_abi::Pid;",
                Some("carrick-linux-abi"),
            ),
        ] {
            assert_eq!(
                some().named_in(file, text),
                who,
                "whom {file} names: {text}"
            )
        }
    }
    #[test]
    fn only_the_models_ask_for_their_feature() {
        const ROOT: &str = "crates/carrick-kernel/src/lib.rs";
        const BRINGS: &str = "#![cfg_attr(not(any(test, feature = \"model\")), no_std)]\n\
            #[cfg(any(test, feature = \"model\"))]\n#[doc(hidden)]\npub mod model;\n";
        let file = "crates/carrick-kernel/src/process.rs";
        let at_once =
            "const AT_ONCE: usize = if cfg!(any(test, feature = \"model\")) { 1 } else { 16 };";
        let over_lines = "#[cfg(any(\n    test,\n    feature = \"model\",\n))]\nfn waits() {}";
        for (file, text, asks) in [
            (ROOT, BRINGS, false),
            (ROOT, &format!("{BRINGS}{at_once}"), true),
            (ROOT, &format!("{BRINGS}{BRINGS}"), true),
            (file, BRINGS, true),
            (file, at_once, true),
            (file, over_lines, true),
            ("crates/carrick-mem/src/lib.rs", over_lines, true),
            (file, "// Not with cfg!(feature = \"model\").", false),
            (file, "#[cfg(feature = \"programs\")]", false),
            ("crates/carrick-kernel/src/model/plain.rs", at_once, false),
        ] {
            assert_eq!(
                asks_for_the_models(file, text),
                asks,
                "who asks here, in {file}: {text}"
            )
        }
    }
    #[test]
    fn the_list_only_shrinks() {
        let found = |files: &[&str]| files.iter().map(|&file| file.to_owned()).collect();
        let left = [left("a.rs", "for now")];
        assert_eq!(differs(&found(&["a.rs"]), &left), [""; 0]);
        assert_eq!(
            differs(&found(&["a.rs", "b.rs"]), &left),
            ["b.rs is the core's, and names a crate of Linux's, or the runner"]
        );
        assert_eq!(
            differs(&found(&[]), &left),
            ["a.rs names no crate of Linux's any more: take it off the list"]
        );
    }
}

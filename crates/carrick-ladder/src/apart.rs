//! What of the core still names Linux. Each personality can be built, tested and left out on its own, so the core has to do without any,
//! in its tests too.
//!
//! **A crate is the core's unless it says otherwise by its name:** whatever has `linux` in it is Linux's, and the runner and the image
//! store are neither. So a new crate is the core's from its first day.
//!
//! It reads what a file does, and not its comments: a hint at who uses something needs nobody.
use carrick_wire::wrong;
use std::{collections::BTreeSet, fs, io, path::Path};

/// They stand on the core and on Linux.
const BESIDE: [&str; 2] = ["carrick-ladder", "carrick-oci"];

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
/// All that is left (#5337). A line goes with the last name in its file, and none is ever added.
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
    left("crates/carrick-kernel/src/model/family.rs", LINUXS),
    left(
        "crates/carrick-kernel/src/model/forks.rs",
        "two of its scenarios are about signals",
    ),
    left(
        "crates/carrick-kernel/src/model/futexes.rs",
        "it runs the table of sleepers, which is Linux's file",
    ),
    left(
        "crates/carrick-kernel/src/model/mod.rs",
        "it takes in files of Linux's for these models",
    ),
    left("crates/carrick-kernel/src/model/names.rs", LINUXS),
    left("crates/carrick-kernel/src/model/sleeps.rs", LINUXS),
    left(
        "crates/carrick-kernel/src/model/threads.rs",
        "it stands on `family.rs`",
    ),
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
    /// Which crate of Linux's this text names, but for its comments. Rust writes a name with `_`, and cargo with `-`.
    pub fn named_in(&self, text: &str) -> Option<&str> {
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
                self.linuxs.get(&word).map(|it| &it[..])
            })
    }
    /// The files of the core that name Linux, sorted.
    ///
    /// # Errors
    /// If one of them can't be read.
    pub fn names_linux(&self, root: &Path) -> io::Result<BTreeSet<String>> {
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
                if self.named_in(&String::from_utf8_lossy(&bytes)).is_some() {
                    all.insert(name);
                }
            }
        }
        Ok(all)
    }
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
        .map(|file| format!("{file} is the core's, and names a crate of Linux's"))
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
            assert_eq!(some().named_in(text), who, "whom this names: {text}")
        }
    }
    #[test]
    fn the_list_only_shrinks() {
        let found = |files: &[&str]| files.iter().map(|&file| file.to_owned()).collect();
        let left = [left("a.rs", "for now")];
        assert_eq!(differs(&found(&["a.rs"]), &left), [""; 0]);
        assert_eq!(
            differs(&found(&["a.rs", "b.rs"]), &left),
            ["b.rs is the core's, and names a crate of Linux's"]
        );
        assert_eq!(
            differs(&found(&[]), &left),
            ["a.rs names no crate of Linux's any more: take it off the list"]
        );
    }
}

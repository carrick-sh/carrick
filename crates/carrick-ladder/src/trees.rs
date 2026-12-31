//! Nobody outside `carrick-files` asks which kind of tree a file is in: `DESIGN.md` 4.11, rule 8.
//!
//! The crate has no such question any more, so nobody can ask it by accident. This finds whoever brings one back, on either side of the door.
use carrick_wire::wrong;
use std::{fs, io, path::Path};

/// The crate that may know.
const KNOWS: &str = "carrick-files";
/// The questions that there were, and the same for the kinds that come.
const QUESTIONS: [&str; 8] = [
    "is_made",
    "is_image",
    "is_memory",
    "is_layer",
    "is_host",
    "has_birth",
    "is_made_up",
    "kind_of_tree",
];

/// The first question in this text, but for its comments. `inside` is a file of the crate that knows: there only what it gives to others counts.
///
/// A tree by its type is such a question too: `node.tree::<Proc>()`.
fn question(text: &str, inside: bool) -> Option<String> {
    let of_a_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let lines = text.lines().map(str::trim_start);
    lines
        .filter(|line| !line.starts_with("//"))
        .filter(|line| !inside || line.starts_with("pub fn ") || line.starts_with("pub const fn "))
        .find_map(|line| {
            let mut words = line.split(|c| !of_a_name(c));
            let asks = words.find(|word| QUESTIONS.contains(word));
            let by_type = [".tree::<", "fn tree<"].into_iter();
            let mut by_type = by_type.filter(|it| line.contains(it));
            let asks = asks.or_else(|| by_type.next().filter(|_| !wrong!(ATypeIsNoQuestion)));
            asks.map(str::to_owned)
        })
}
/// Whoever does, and what: each file of a crate that can have a file in its hands, sorted. `crates` is the folder of our crates.
///
/// # Errors
/// If one of them can't be read.
pub fn ask_for_a_kind(crates: &Path) -> io::Result<Vec<String>> {
    let mut all = Vec::new();
    let mut next = Vec::new();
    for entry in fs::read_dir(crates)? {
        let folder = entry?.path();
        let uses = fs::read_to_string(folder.join("Cargo.toml"))?;
        if uses.lines().any(|line| line.starts_with(KNOWS)) || folder.ends_with(KNOWS) {
            next.push(folder)
        }
    }
    while let Some(folder) = next.pop() {
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                if entry.file_name() != "target" {
                    next.push(path)
                }
                continue;
            }
            // This file has them all, for its own test.
            if path.extension().is_none_or(|it| it != "rs") || path.ends_with("src/trees.rs") {
                continue;
            }
            let name = path.strip_prefix(crates).unwrap_or(&path);
            if let Some(asks) = question(&fs::read_to_string(&path)?, name.starts_with(KNOWS)) {
                all.push(format!("{}: {asks}", name.display()))
            }
        }
    }
    all.sort();
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_question_is_seen() {
        let asks = |text: &str| question(text, false);
        for text in [
            "    if there.place.is_made() {",
            "let old = covered.is_some_and(Node::has_birth);",
            "if node.tree::<crate::proc::Proc<S>>().is_some() {",
        ] {
            assert!(asks(text).is_some(), "what this asks: {text}")
        }
        for text in [
            "// if there.place.is_made() {",
            "let is_made_again = true;",
            "match place.can().data {",
        ] {
            assert_eq!(asks(text), None, "this asks nothing: {text}")
        }
        let private = "    pub(crate) const fn has_birth(self) -> bool {";
        assert_eq!(question(private, true), None, "it's the crate's own");
        let public = private.replace("pub(crate)", "pub");
        assert!(question(&public, true).is_some(), "anybody can ask that")
    }
}

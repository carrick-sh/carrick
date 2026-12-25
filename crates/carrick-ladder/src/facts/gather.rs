//! Finds the files in `programs/facts` and `calls`, and writes the Rust that has all of them, for `src/facts.rs`. A file with
//! something wrong about it stops the build, with a sentence that says what. The build script has this file too: `build/main.rs`.
use super::wrong;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

/// What a folder has a file for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Programs,
    Calls,
}
impl Kind {
    pub const ALL: [Kind; 2] = [Kind::Programs, Kind::Calls];

    /// Where its files are, in the ladder's own folder.
    pub fn folder(self) -> &'static str {
        match self {
            Kind::Programs => "programs/facts",
            Kind::Calls => "calls",
        }
    }
    /// What the build script calls its output.
    pub fn output(self) -> &'static str {
        match self {
            Kind::Programs => "programs.rs",
            Kind::Calls => "calls.rs",
        }
    }
    /// How a file of it begins its one constant.
    fn constant(self) -> &'static str {
        match self {
            Kind::Programs => "pub const PROGRAM: Program =",
            Kind::Calls => "pub const CALL: Works =",
        }
    }
}

/// The names of all files there, in their order. A folder that isn't there has none, and then a test misses every program.
pub fn names(ladder: &Path, kind: Kind) -> io::Result<Vec<String>> {
    let folder = ladder.join(kind.folder());
    let mut names = Vec::new();
    let mut wrong = Vec::new();
    let files = match fs::read_dir(&folder) {
        Err(why) if why.kind() == io::ErrorKind::NotFound => return Ok(names),
        files => files?,
    };
    for file in files {
        let file = file?.file_name().to_string_lossy().into_owned();
        // An editor keeps one of its own beside each file that is open.
        if file.starts_with('.') {
            continue;
        }
        match file.strip_suffix(".rs").filter(|name| is_a_name(name)) {
            Some(name) => names.push(name.to_owned()),
            None => wrong.push(format!(
                "{}/{file} isn't the name of a program or a call, and `.rs`",
                kind.folder()
            )),
        }
    }
    names.sort();
    refuse(wrong)?;
    Ok(names)
}
fn is_a_name(name: &str) -> bool {
    let of_one = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
    name.starts_with(|c: char| c.is_ascii_lowercase()) && name.chars().all(of_one)
}
fn refuse(wrong: Vec<String>) -> io::Result<()> {
    match wrong.is_empty() || wrong!(AWrongFileIsBuilt) {
        true => Ok(()),
        false => Err(io::Error::other(wrong.join("\n"))),
    }
}

/// All that is wrong with these files, as far as their text says it. The compiler asks for the rest: `facts::check`.
fn wrong_with(ladder: &Path, kind: Kind, names: &[String]) -> io::Result<Vec<String>> {
    let mut wrong = Vec::new();
    for name in names {
        let file = format!("{}/{name}.rs", kind.folder());
        let text = fs::read_to_string(ladder.join(&file))?;
        let count = text.matches(kind.constant()).count();
        if count != 1 {
            wrong.push(format!(
                "{file} needs one `{}…`, and has {count}",
                kind.constant()
            ));
        }
        match kind {
            Kind::Programs => {
                let sources = [
                    format!("programs/{name}.rs"),
                    format!("programs/std/src/bin/{name}.rs"),
                ];
                if !sources.iter().any(|source| ladder.join(source).exists()) {
                    let sources = sources.join(" nor ");
                    wrong.push(format!(
                        "{file} is about a program that isn't there: neither {sources}"
                    ));
                }
            }
            // The compiler knows them all.
            Kind::Calls => {}
        }
    }
    Ok(wrong)
}
/// What `carrick_linux_abi::Call` calls it: `rt_sigaction` is `RtSigaction`.
fn variant(name: &str) -> String {
    let word = |word: &str| {
        let mut letters = word.chars();
        let first = letters.next().map(|first| first.to_ascii_uppercase());
        first.into_iter().chain(letters).collect::<String>()
    };
    name.split('_').map(word).collect()
}

/// The Rust that has all files of this kind, or everything that is wrong with them.
pub fn gather(ladder: &Path, kind: Kind) -> io::Result<String> {
    let names = names(ladder, kind)?;
    refuse(wrong_with(ladder, kind, &names)?)?;
    let folder = ladder.join(kind.folder());
    let path = |name: &str| -> PathBuf { folder.join(format!("{name}.rs")) };
    let mut out = String::from("// The build script has written this: src/facts/gather.rs.\n");
    out += "use crate::facts::check;\n";
    for name in &names {
        out += &format!("#[path = {:?}]\nmod of_{name};\n", path(name));
    }
    let (of, constant) = match kind {
        Kind::Programs => ("Program", "PROGRAM"),
        Kind::Calls => ("Works", "CALL"),
    };
    out += &format!("pub const ALL: &[crate::facts::{of}] = &[\n");
    for name in &names {
        out += &format!("    of_{name}::{constant},\n");
    }
    out += "];\n";
    for name in &names {
        let file = format!("{}/{name}.rs", kind.folder());
        let its = format!("&of_{name}::{constant}");
        let asked = match kind {
            Kind::Programs => vec![
                (
                    format!("check::is_about({its}, {name:?})"),
                    format!("{file} is about another program than {name}"),
                ),
                (
                    format!("check::has_its_cases({its})"),
                    format!(
                        "{file} has a case that runs another program, or whose name isn't {name} or {name}-SOMETHING, or is there twice"
                    ),
                ),
                (
                    format!("check::says_why({its})"),
                    format!("{file} has a fact with an empty reason"),
                ),
            ],
            Kind::Calls => {
                let call = format!("Call::{}", variant(name));
                vec![
                    (
                        format!("matches!({its}.call, crate::facts::{call})"),
                        format!("{file} should be about `{call}`"),
                    ),
                    (
                        format!("check::call_says_why({its})"),
                        format!("{file} has an empty reason"),
                    ),
                ]
            }
        };
        for (is_right, why) in asked {
            if wrong!(NobodyAsksWhy) && is_right.contains("says_why") {
                continue;
            }
            out += &format!("const _: () = assert!({is_right}, {why:?});\n");
        }
    }
    Ok(out)
}

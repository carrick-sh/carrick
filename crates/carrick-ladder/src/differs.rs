//! Where carrick doesn't say what real Linux says, line by line.
//!
//! A case of slice 2 that asks for what nobody has written yet has a file in `differs`. That has all that Linux says, and what
//! carrick says instead, with the reason above it. The tests compare it to the line. So nothing else that goes wrong can hide
//! behind a call that is missing.
use crate::{
    native::{NativeRecord, RecordStatus, RunDigest},
    programs::TargetArch,
};
use carrick_wire::wrong;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

/// A line of the file is a reason if it begins with this. Any other one begins with one of the three below, and the line itself
/// comes after that.
const WHY: char = '#';
const BOTH: char = ' ';
const LINUX: char = '-';
const CARRICK: char = '+';

fn folder(arch: TargetArch) -> PathBuf {
    let all = Path::new(env!("CARGO_MANIFEST_DIR")).join("differs");
    all.join(arch.name())
}
/// The file of a record with this name.
pub fn path(record: &str, arch: TargetArch) -> PathBuf {
    folder(arch).join(format!("{record}.txt"))
}
/// Of what a file says, all but the reasons.
///
/// # Errors
///
/// If there is no such file, or it has no reason.
pub fn read(record: &str, arch: TargetArch) -> io::Result<String> {
    let text = fs::read_to_string(path(record, arch))?;
    let is_why = |line: &&str| line.starts_with(WHY);
    if !text.lines().any(|line| is_why(&line)) {
        return Err(io::Error::other("it doesn't say why"));
    }
    let rest = text.lines().filter(|line| !is_why(line));
    Ok(rest.flat_map(|line| [line, "\n"]).collect())
}
/// All that have a file.
///
/// # Errors
///
/// If the folder can't be read.
pub fn all(arch: TargetArch) -> io::Result<Vec<String>> {
    let files = match fs::read_dir(folder(arch)) {
        Err(why) if why.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        files => files?,
    };
    let name = |file: io::Result<fs::DirEntry>| {
        let path = file?.path();
        let name = path.file_stem().unwrap_or_default();
        Ok(name.to_string_lossy().into_owned())
    };
    let stays = wrong!(AFinishedOneStaysListed).then(|| Ok("forks".to_owned()));
    files.map(name).chain(stays).collect()
}

/// All that a run has said and how it ended, with a mark before each line that only one of the two has.
///
/// `None` if one of them says too much to be kept whole.
pub fn difference(linux: &NativeRecord, ours: &RunDigest) -> Option<String> {
    let text = |ends: &RecordStatus, out: &Option<String>, err: &Option<String>| {
        Some(format!(
            "it ends: {ends:?}\n{}{}",
            out.as_ref()?,
            err.as_ref()?
        ))
    };
    let linux = text(&linux.status, &linux.stdout, &linux.stderr)?;
    let ours = text(&ours.status, &ours.stdout, &ours.stderr)?;
    Some(marked(&linux, &ours))
}
/// With as few marks as there can be. Where a line has changed, Linux's comes first.
fn marked(linux: &str, ours: &str) -> String {
    let [linux, ours] = [linux, ours].map(|text| text.lines().collect::<Vec<_>>());
    // How many lines the two have in common from here on.
    let mut common = vec![vec![0; ours.len() + 1]; linux.len() + 1];
    for (n, line) in linux.iter().enumerate().rev() {
        for (m, other) in ours.iter().enumerate().rev() {
            common[n][m] = match line == other {
                true => common[n + 1][m + 1] + 1,
                false => common[n + 1][m].max(common[n][m + 1]),
            }
        }
    }
    let mut all = String::new();
    let mut says =
        |mark, line: &str| all.extend([mark].into_iter().chain(line.chars()).chain(['\n']));
    let (mut n, mut m) = (0, 0);
    while n < linux.len() || m < ours.len() {
        let is_in_both = n < linux.len() && m < ours.len() && linux[n] == ours[m];
        if is_in_both {
            says(BOTH, linux[n]);
            (n, m) = (n + 1, m + 1)
        } else if m == ours.len() || n < linux.len() && common[n + 1][m] >= common[n][m + 1] {
            says(LINUX, linux[n]);
            n += 1
        } else {
            says(CARRICK, ours[m]);
            m += 1
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_that_only_one_has_is_marked() {
        for (linux, ours, want) in [
            ("a\nb\n", "a\nb\n", " a\n b\n"),
            ("a\nb\nc\n", "a\nx\nc\n", " a\n-b\n+x\n c\n"),
            ("a\nb\nc\n", "a\nc\n", " a\n-b\n c\n"),
            ("a\nc\n", "a\nb\nc\n", " a\n+b\n c\n"),
            ("", "a\n", "+a\n"),
            ("a\n", "", "-a\n"),
            ("a\na\nb\n", "a\nb\nb\n", " a\n-a\n b\n+b\n"),
        ] {
            assert_eq!(marked(linux, ours), want, "{linux:?} and {ours:?}")
        }
    }
}

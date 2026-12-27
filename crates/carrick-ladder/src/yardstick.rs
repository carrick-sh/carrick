//! One image of our own. It has what can go wrong with files and what a real image seldom has: links in chains and circles, a file
//! with three names, one that nobody may read, scripts, a folder with several thousand names, names of 255 bytes, and names that are
//! no text. Slice 3's programs ask about it, on real Linux and later on carrick.
//!
//! [`entries`] is the whole image. A folder on the host can't hold all of it: see [`into_folder`]. An [`archive`] can, and so can [`layers`].

use crate::lines;
use crate::programs::{self, INTERPRETS, NOTHING, Spec, TargetArch};
use carrick_elf::{
    Address, FileHeader, FileKind, FileOffset, Ident, Machine, Segment, SegmentFlags, SegmentKind,
};
use carrick_linux_abi::{Gid, Mode, Uid};
use carrick_wire::{bytes_of, wrong};
#[cfg(unix)]
use std::{
    ffi::OsStr,
    fs::{self, Permissions},
    os::unix::{
        ffi::OsStrExt,
        fs::{PermissionsExt, symlink},
    },
    path::Path,
};
use std::{io, iter};
use tar::EntryType;

/// What is at a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    Folder,
    File(Vec<u8>),
    /// A symbolic link, and where it leads.
    Link(Vec<u8>),
    /// One more name for the file that has this one.
    Same(Vec<u8>),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// From the root, without a slash before it.
    pub path: Vec<u8>,
    pub what: What,
    /// Its rights. What kind of file it is, `what` says.
    pub mode: Mode,
    pub owner: (Uid, Gid),
}
/// When everything in it was written: 2001-02-03 04:05:06 UTC.
pub const WRITTEN: u64 = 981_173_106;

fn entry(path: impl Into<Vec<u8>>, mode: u32, what: What) -> Entry {
    Entry {
        path: path.into(),
        what,
        mode: Mode(mode),
        owner: (Uid(0), Gid(0)),
    }
}
pub(crate) fn folder(path: impl Into<Vec<u8>>) -> Entry {
    entry(path, 0o755, What::Folder)
}
pub(crate) fn file(path: impl Into<Vec<u8>>, bytes: impl Into<Vec<u8>>) -> Entry {
    entry(path, 0o644, What::File(bytes.into()))
}
pub(crate) fn runs(path: impl Into<Vec<u8>>, bytes: impl Into<Vec<u8>>) -> Entry {
    entry(path, 0o755, What::File(bytes.into()))
}
pub(crate) fn link(path: impl Into<Vec<u8>>, target: impl Into<Vec<u8>>) -> Entry {
    entry(path, 0o777, What::Link(target.into()))
}

/// The [`lines`](crate::lines) that slice 4 sorts.
pub fn four_million_lines() -> Entry {
    file(lines::PATH, lines::in_no_order())
}

/// One of our programs, at the root.
pub fn program(spec: &Spec, arch: TargetArch) -> io::Result<Entry> {
    Ok(runs(spec.name, programs::committed_bytes(spec, arch)?))
}
/// Everything in the image but its root and the programs that ask about it. A folder comes before what is in it, and a file before its
/// other names.
pub fn entries(arch: TargetArch) -> io::Result<Vec<Entry>> {
    let mut all = vec![
        program(&INTERPRETS, arch)?,
        // For `starts`.
        program(&NOTHING, arch)?,
    ];
    all.extend(files());
    all.extend(links());
    all.extend(a_small_tree());
    all.extend(names());
    all.extend(scripts());
    all.extend(starts_wrongly(arch));
    Ok(all)
}

/// A page is 4096 bytes here, as on both CPUs.
const PAGE: usize = 4096;
fn files() -> Vec<Entry> {
    // Each page has a letter of its own, and the last one ends early.
    let mut pages = Vec::new();
    for (letter, len) in [(b'a', PAGE), (b'b', PAGE), (b'c', PAGE), (b'd', 100)] {
        pages.extend(iter::repeat_n(letter, len))
    }
    vec![
        file("greeting", "hello from an image\n"),
        file("empty", ""),
        file("page", vec![b'p'; PAGE]),
        file("pages", pages),
        entry("private", 0, What::File(b"nobody may read this\n".into())),
        Entry {
            owner: (Uid(1000), Gid(100)),
            ..entry("somebodys", 0o640, What::File(b"mine\n".into()))
        },
        entry("runs_as_its_owner", 0o4755, What::File(Vec::new())),
        // Three names, and one of them is in another folder.
        folder("same"),
        folder("same/deeper"),
        file("same/one", "one file\n"),
        entry("same/two", 0o644, What::Same(b"same/one".into())),
        entry("same/deeper/three", 0o644, What::Same(b"same/one".into())),
    ]
}
fn links() -> Vec<Entry> {
    let mut all = vec![
        folder("links"),
        link("links/file", "../greeting"),
        link("links/file_with_a_slash", "../greeting/"),
        link("links/folder", "../same"),
        link("links/folder_with_a_slash", "../same/"),
        link("links/nothing", "../there is nothing"),
        link("links/nothing_further", "../there is/nothing"),
        link("links/itself", "itself"),
        link("links/round", "and_round"),
        link("links/and_round", "round"),
        link("links/here", "."),
        link("links/up", ".."),
        link("links/root", "/"),
        link("links/above", "../../../../.."),
        link("links/from_the_root", "/greeting"),
        link("links/from_above", "/../../greeting"),
        link("links/private", "../private"),
        // The longest that there is: limits.h(0p), PATH_MAX.
        link(
            "links/long",
            ["./".repeat(2041).as_str(), "../greeting"].concat(),
        ),
        folder("links/chain"),
        link("links/chain/1", "../../greeting"),
        // The same, but it ends with a folder.
        folder("links/steps"),
        link("links/steps/1", "../../same"),
    ];
    for step in 2..=41 {
        for chain in ["chain", "steps"] {
            let path = format!("links/{chain}/{step}");
            all.push(link(path, (step - 1).to_string()))
        }
    }
    all
}
/// Each of nine names may come after each other one, so a test can try every path of so many parts.
fn a_small_tree() -> Vec<Entry> {
    vec![
        folder("tree"),
        file("tree/file", "a file\n"),
        link("tree/to_file", "file"),
        link("tree/to_folder", "folder"),
        link("tree/to_nothing", "nothing"),
        link("tree/to_itself", "to_itself"),
        link("tree/to_root", "/tree"),
        folder("tree/folder"),
        file("tree/folder/file", "another file\n"),
        link("tree/folder/to_file", "../file"),
        link("tree/folder/to_folder", "../folder"),
        link("tree/folder/to_nothing", "../folder/nothing"),
        link("tree/folder/to_root", ".."),
        entry("tree/folder/folder", 0, What::Folder),
        link("tree/folder/folder/to_folder", "../../to_folder/to_root"),
    ]
}
/// How many files there are in `many`.
pub const MANY: usize = 3000;
fn names() -> Vec<Entry> {
    let long = |letter: u8| [&b"names/"[..], &[letter; 255]].concat();
    // 85 times three bytes.
    let long_text = ["names/", &"\u{20ac}".repeat(85)].concat();
    let mut all = vec![
        folder("names"),
        file(long(b'x'), "255 bytes\n"),
        folder(long(b'y')),
        file([&long(b'y')[..], &long(b'z')[5..]].concat(), "deeper\n"),
        file(long_text, "85 letters\n"),
        // These are no text, or none that anybody would print as it is.
        file(b"names/\xff\xfe", "no text\n"),
        file(b"names/half a letter \xe2\x82", "no text\n"),
        file("names/two\nlines", "a newline\n"),
        file("names/a blank", "a blank\n"),
        file("names/ ", "only a blank\n"),
        file("names/...", "three dots\n"),
        file("names/.hidden", "a dot\n"),
        file("names/back\\slash", "a backslash\n"),
        // Two files, for whoever thinks that both are one.
        file("names/Upper", "upper\n"),
        file("names/upper", "lower\n"),
        file("names/\u{e9}", "one letter\n"),
        file("names/e\u{301}", "two that look like it\n"),
        folder("many"),
        folder("nobody_is_here"),
    ];
    all.extend((0..MANY).map(|which| file(format!("many/{which:04}"), "")));
    all
}

/// What a script asks for: [`INTERPRETS`].
const INTERPRETER: &str = "/interprets";
/// So many bytes of a script's first line count: execve(2).
const LINE: usize = 256;
fn scripts() -> Vec<Entry> {
    // Its name ends as the line does: after so many bytes, with the newline.
    let slashes = |len: usize| {
        let name = &INTERPRETER[1..];
        let before = "/".repeat(len - "#!".len() - name.len() - 1);
        format!("#!{before}{name}\n")
    };
    let mut all = vec![
        folder("first_lines"),
        folder("first_lines/nested"),
        entry(
            "first_lines/not_to_run",
            0o644,
            What::File(b"#!/interprets\n".into()),
        ),
        link("first_lines/by_link", "plain"),
        link("links/interprets", INTERPRETER),
    ];
    let mut script =
        |name: &str, bytes: &[u8]| all.push(runs(format!("first_lines/{name}"), bytes));
    script("plain", b"#!/interprets\n");
    script("more_lines", b"#!/interprets\nand more\n");
    script("no_newline", b"#!/interprets");
    script("blanks", b"#! \t /interprets \t \n");
    script(
        "argument",
        b"#!/interprets one  argument with blanks \t \nmore\n",
    );
    script("relative", b"#!interprets\n");
    script("interpreter_by_link", b"#!/links/interprets\n");
    script("zero", b"#!/interprets\0 and more\n");
    script("carriage_return", b"#!/interprets\r\n");
    script("only_the_marks", b"#!");
    script("nothing", b"#!\n");
    script("only_blanks", b"#!  \t \n");
    script("one_mark", b"#/interprets\n");
    script("text", b"/interprets\n");
    script("empty", b"");
    script("to_nothing", b"#!/there is/nothing\n");
    script("to_a_folder", b"#!/first_lines\n");
    script("to_no_program", b"#!/greeting\n");
    script("to_text", b"#!/first_lines/text\n");
    script("to_nobodys", b"#!/private\n");
    script("to_itself", b"#!/first_lines/to_itself\n");
    for len in [LINE - 1, LINE, LINE + 1, LINE + 2] {
        script(&format!("name_ends_at_{len}"), slashes(len).as_bytes())
    }
    let long = format!("#!/interprets {}\n", "x".repeat(LINE));
    script("long_argument", long.as_bytes());
    script("nested/1", b"#!/interprets\n");
    for more in 2..=7 {
        let line = format!("#!/first_lines/nested/{} {more}\n", more - 1);
        script(&format!("nested/{more}"), line.as_bytes())
    }
    all
}

/// A program that does nothing itself, because another one is started in its place: its interpreter, elf(5). This one is started at
/// an address where our own programs aren't.
struct Program {
    /// Its zero included, if it has one.
    interpreter: Vec<u8>,
    kind: FileKind,
    /// How many bytes its last part has in memory. In the file it has [`Program::PART`].
    memory: u64,
    flags: SegmentFlags,
}
impl Program {
    const AT: u64 = 0x1000_0000;
    const PART: usize = 100;
    fn wants(interpreter: &str) -> Program {
        Program {
            interpreter: [interpreter.as_bytes(), b"\0"].concat(),
            kind: FileKind::FIXED,
            memory: Self::PART as u64,
            flags: SegmentFlags::READ,
        }
    }
    /// Its head and the interpreter's path are in the first page of the file, and the last part in the second. A third page follows,
    /// so that whoever maps too much shows it.
    fn bytes(&self, arch: TargetArch) -> Vec<u8> {
        let page = PAGE as u64;
        let head = size_of::<FileHeader>() as u64;
        let before = head + 3 * size_of::<Segment>() as u64;
        let machine = match arch {
            TargetArch::X86_64 => Machine::X86_64,
            TargetArch::Aarch64 => Machine::AARCH64,
        };
        let header = FileHeader {
            ident: Ident::ELF64,
            kind: self.kind,
            machine,
            version: 1,
            entry: Address(Self::AT + 0x123),
            segments: FileOffset(head),
            sections: FileOffset(0),
            flags: 0,
            own_len: size_of::<FileHeader>() as u16,
            segment_len: size_of::<Segment>() as u16,
            segment_count: 3,
            section_len: 0,
            section_count: 0,
            section_names: 0,
        };
        let part = |kind, flags, from: u64, file: u64, memory: u64| Segment {
            kind,
            flags,
            offset: FileOffset(from),
            address: Address(Self::AT + from),
            physical: Address(Self::AT + from),
            file_len: file,
            memory_len: memory,
            align: page,
        };
        let path = self.interpreter.len() as u64;
        let segments = [
            part(
                SegmentKind::INTERPRETER,
                SegmentFlags::READ,
                before,
                path,
                path,
            ),
            part(
                SegmentKind::LOAD,
                SegmentFlags::READ,
                0,
                before + path,
                before + path,
            ),
            part(
                SegmentKind::LOAD,
                self.flags,
                page,
                Self::PART as u64,
                self.memory,
            ),
        ];
        let mut all = bytes_of(&header).to_vec();
        all.extend(segments.iter().flat_map(bytes_of));
        all.extend(&self.interpreter);
        for letter in [b'P', b'Q'] {
            all.resize(all.len().next_multiple_of(PAGE), 0);
            all.extend([letter; PAGE])
        }
        all
    }
}
fn starts_wrongly(arch: TargetArch) -> Vec<Entry> {
    let mut all = vec![folder("wants")];
    let mut add =
        |name: &str, program: Program| all.push(runs(format!("wants/{name}"), program.bytes(arch)));
    let wants = Program::wants;
    add("well", wants(INTERPRETER));
    add("by_link", wants("/links/interprets"));
    add("relative", wants("interprets"));
    add("not_there", wants("/there is/nothing"));
    add("a_folder", wants("/first_lines"));
    add("nobody_may_run_it", wants("/greeting"));
    add("a_script", wants("/first_lines/plain"));
    add("too_short", wants("/first_lines/text"));
    add("empty", wants("/first_lines/empty"));
    add("long_but_no_program", wants("/wants/zeros"));
    // The interpreter wants one itself, and nobody looks.
    add("twice", wants("/wants/movable"));
    let no_zero = INTERPRETER.as_bytes().to_vec();
    add(
        "no_zero",
        Program {
            interpreter: no_zero,
            ..wants("")
        },
    );
    add("no_path", wants(""));
    let long = Program::PART as u64 + PAGE as u64;
    add(
        "rest_to_read",
        Program {
            memory: long,
            ..wants(INTERPRETER)
        },
    );
    let flags = SegmentFlags(SegmentFlags::READ.0 | SegmentFlags::WRITE.0);
    add(
        "rest_to_write",
        Program {
            memory: long,
            flags,
            ..wants(INTERPRETER)
        },
    );
    add(
        "movable",
        Program {
            kind: FileKind::MOVABLE,
            ..wants(INTERPRETER)
        },
    );
    all.push(runs("wants/zeros", vec![0; PAGE]));
    all
}

/// The same image, but in the layers that somebody would get who had changed it twice. The first has names that the second takes away, and
/// other files and links in the place of some. The last brings one more name for a file, and has to bring the file again for that.
pub fn layers(arch: TargetArch) -> io::Result<Vec<Vec<Entry>>> {
    let mut first = entries(arch)?;
    let mut second = Vec::new();
    let mut third = Vec::new();
    for one in &mut first {
        let right = one.clone();
        match &one.path[..] {
            // Another text, other rights and another owner.
            b"greeting" => {
                *one = Entry {
                    owner: (Uid(7), Gid(7)),
                    ..entry("greeting", 0o600, What::File(b"an old greeting\n".into()))
                };
                second.push(right)
            }
            // What was a folder is a link now, and what was a link is a file.
            b"links/up" => {
                *one = folder("links/up");
                second.push(right)
            }
            b"page" => {
                *one = link("page", "pages");
                second.push(right)
            }
            b"nobody_is_here" => second.extend([right, mark("nobody_is_here/.wh..wh..opq")]),
            b"same/one" | b"same/two" | b"same/deeper/three" => third.push(right),
            _ => {}
        }
    }
    first.retain(|one| !third.contains(one) || one.path == b"same/one");
    first.extend([
        file("nobody_is_here/somebody", "gone\n"),
        file("links/up/a_file", "gone\n"),
        file("tree/gone", "gone\n"),
        folder("gone"),
        file("gone/file", "gone\n"),
    ]);
    if !wrong!(AMarkIsForgotten) {
        second.push(mark("tree/.wh.gone"))
    }
    if !wrong!(AMarkInTheRootIsForgotten) {
        second.push(mark(".wh.gone"))
    }
    // Each layer names the folders above what it brings, as those of a build do. If it doesn't, Docker makes them anew, as of now.
    let folders = entries(arch)?;
    let folders = folders.iter().filter(|one| one.what == What::Folder);
    for layer in [&mut second, &mut third] {
        let is_above = |folder: &Entry, one: &Entry| {
            let below = one.path.strip_prefix(&folder.path[..]);
            below.is_some_and(|rest| rest.starts_with(b"/"))
        };
        let above = folders.clone().filter(|folder| {
            layer.iter().any(|one| is_above(folder, one)) && !layer.contains(folder)
        });
        let above: Vec<Entry> = above.cloned().collect();
        layer.splice(..0, above);
    }
    Ok(vec![first, second, third])
}
/// A name that is gone, or all names of a folder: layer.md of the OCI image specification.
fn mark(path: &str) -> Entry {
    file(path, "")
}

/// Puts the image into this empty folder. Owners and times stay behind, and everything can be read by whoever runs this, because nobody else
/// could pack it.
///
/// Linux can keep the rest. A Mac can't: its file system wants names that are text, and takes `Upper` and `upper` for one. So there only an
/// [`archive`] has it all, and this is for a few entries.
#[cfg(unix)]
#[expect(
    clippy::disallowed_methods,
    reason = "it goes into an image, and nobody runs it from here"
)]
pub fn into_folder(entries: &[Entry], root: &Path) -> io::Result<()> {
    let at = |path: &[u8]| root.join(OsStr::from_bytes(path));
    for entry in entries {
        let path = at(&entry.path);
        let readable = match &entry.what {
            What::Folder => {
                fs::create_dir(&path)?;
                0o700
            }
            What::File(bytes) => {
                fs::write(&path, bytes)?;
                0o400
            }
            What::Link(target) => {
                symlink(OsStr::from_bytes(target), &path)?;
                continue;
            }
            What::Same(first) => {
                match wrong!(AHardLinkIsACopy) {
                    true => _ = fs::copy(at(first), &path)?,
                    false => fs::hard_link(at(first), &path)?,
                }
                continue;
            }
        };
        let mode = match wrong!(EverybodyMayDoAll) {
            true => 0o777,
            false => entry.mode.0 | readable,
        };
        fs::set_permissions(&path, Permissions::from_mode(mode))?
    }
    Ok(())
}

/// These as one tar archive: a layer of an image, or all of it for `docker import`. **It has the names and targets as they are.** The `tar`
/// crate would tidy them up, so that `/` became `//`, and it doesn't write `..`.
pub fn archive(entries: &[Entry]) -> io::Result<Vec<u8>> {
    let mut out = tar::Builder::new(Vec::new());
    for entry in entries {
        let mut head = tar::Header::new_gnu();
        head.set_mode(entry.mode.0);
        head.set_uid(entry.owner.0.0.into());
        head.set_gid(entry.owner.1.0.into());
        head.set_mtime(WRITTEN);
        let (kind, leads_to, bytes) = match &entry.what {
            What::Folder => (EntryType::Directory, None, &[][..]),
            What::File(bytes) => (EntryType::Regular, None, &bytes[..]),
            What::Link(target) => (EntryType::Symlink, Some(target), &[][..]),
            What::Same(first) => (EntryType::Link, Some(first), &[][..]),
        };
        head.set_entry_type(kind);
        head.set_size(bytes.len() as u64);
        let fields = head.as_old_mut();
        for (kind, name, room) in [
            (EntryType::GNULongLink, leads_to, &mut fields.linkname),
            (EntryType::GNULongName, Some(&entry.path), &mut fields.name),
        ] {
            let name = name.map_or(&[][..], |name| name);
            let Some(room) = room.get_mut(..name.len()) else {
                // It comes before the head, as an entry of its own.
                let name = [name, b"\0"].concat();
                let mut long = tar::Header::new_gnu();
                long.set_entry_type(kind);
                long.set_size(name.len() as u64);
                long.set_cksum();
                out.append(&long, &name[..])?;
                continue;
            };
            room.copy_from_slice(name)
        }
        head.set_cksum();
        out.append(&head, bytes)?
    }
    out.into_inner()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::folder::Folder;
    use std::{collections::BTreeMap, os::unix::fs::MetadataExt};

    fn is_below(folder: &[u8], path: &[u8]) -> bool {
        let rest = path.strip_prefix(folder);
        rest.is_some_and(|rest| rest.starts_with(b"/"))
    }
    /// What somebody gets who puts each layer over the ones before it: layer.md of the OCI image specification. A mark is for what is below
    /// its own layer.
    fn over_each_other(layers: Vec<Vec<Entry>>) -> BTreeMap<Vec<u8>, Entry> {
        const GONE: &str = ".wh.";
        const ALL_GONE: &str = ".wh..wh..opq";
        let mut all = BTreeMap::new();
        for layer in layers {
            let (mut marks, mut brings) = (Vec::new(), Vec::new());
            for one in layer {
                // Some names are no text, but no mark's is.
                let path = String::from_utf8_lossy(&one.path).into_owned();
                match path.rsplit_once('/').unwrap_or(("", &path)) {
                    (folder, ALL_GONE) => marks.push((folder.to_owned(), true)),
                    (folder, name) => match name.strip_prefix(GONE) {
                        Some(name) if folder.is_empty() => marks.push((name.to_owned(), false)),
                        Some(name) => marks.push((format!("{folder}/{name}"), false)),
                        None => brings.push(one),
                    },
                }
            }
            for (gone, stays) in marks {
                let gone = gone.as_bytes();
                all.retain(|path: &Vec<u8>, _| !is_below(gone, path) && (stays || path != gone))
            }
            for one in brings {
                if one.what != What::Folder {
                    all.retain(|path, _| !is_below(&one.path, path))
                }
                all.insert(one.path.clone(), one);
            }
        }
        all
    }
    /// Docker says the same of them: `our_image_is_the_same_in_layers_and_as_one` in `tests/native/layers.rs`. Not every machine has it.
    #[test]
    fn the_layers_make_the_same_image() {
        for arch in TargetArch::ALL {
            let ours = entries(arch).expect("the image").into_iter();
            let ours: BTreeMap<_, _> = ours.map(|one| (one.path.clone(), one)).collect();
            let made = over_each_other(layers(arch).expect("its layers"));
            let more = made.keys().filter(|path| !ours.contains_key(*path));
            let more: Vec<_> = more.map(|path| String::from_utf8_lossy(path)).collect();
            assert!(more.is_empty(), "nobody has taken these away: {more:?}");
            for (path, one) in &ours {
                let name = String::from_utf8_lossy(path);
                assert!(
                    made.get(path) == Some(one),
                    "{name} isn't there, or is another"
                );
            }
        }
    }
    /// A file system that can't have all names of the image has these.
    #[test]
    fn two_names_are_one_file() {
        let root = Folder::new("names").expect("a folder");
        let all = [
            folder("same"),
            file("same/one", "one file\n"),
            entry("two", 0o644, What::Same(b"same/one".into())),
        ];
        into_folder(&all, &root).expect("it takes them");
        let number = |name| fs::metadata(root.join(name)).expect("it's there").ino();
        assert_eq!(number("two"), number("same/one"), "two is another file");
    }
}

//! What the stat family and access(2) say of an image's files, asked by whole programs on the fake CPU.
extern crate std;

use super::*;
use crate::calls::{DATA, Texts, answers_of, boot_on, call, no, program, runs_in};
use carrick_ladder::{
    alone::alone,
    fake_cpu::Step,
    hosted::{launch_in, stop},
    run::packed,
};
use carrick_linux::{About, Contents, Packer, Special, TreePath};
use carrick_linux_abi::{Gid, LINUX, StatX86, TimeSpec, Uid, x86_64::*};
use carrick_wire::{WallTime, bytes_of};
use std::{format, os::unix::fs::FileExt, vec, vec::Vec};

const CWD: u32 = -100_i32 as u32;
const NOFOLLOW: u32 = 0x100;
const EMPTY_PATH: u32 = 0x1000;
const O_PATH: u32 = 0o10_000_000;
const O_NOFOLLOW: u32 = 0o400_000;
const BASIC: u32 = 0x7ff;

const SECOND: i64 = 1_000_000_000;
/// 2001-02-03 04:05:06, and a little more.
const THEN: WallTime = WallTime(981_173_106 * SECOND + 123_456_789);
/// One and a half seconds before 1970.
const BEFORE: WallTime = WallTime(-SECOND - SECOND / 2);
/// One thing of each kind. The numbers of files begin with 1, for the root, and go by their paths.
pub(crate) fn tree() -> Packer<'static> {
    let mut packer = Packer::new();
    let about = |mode, modified| About {
        user: Uid(7),
        group: Gid(8),
        mode: Mode(mode),
        modified,
    };
    let at = |path| TreePath::new(path).expect("a path");
    let bytes = |len| Contents::Here(vec![b'x'; len]);
    let null = Special::Characters(Device::NULL);
    let console = Special::Characters(Device(0x501));
    let all = [
        packer.folder(&at("/"), about(0o755, THEN)),
        packer.device(&at("/console"), about(0o600, THEN), console),
        packer.device(&at("/fifo"), about(0o640, THEN), Special::Pipe),
        packer.file(&at("/file"), about(0o4644, THEN), bytes(5000)),
        packer.folder(&at("/folder"), about(0o1700, BEFORE)),
        packer.folder(&at("/folder/a"), about(0o755, THEN)),
        packer.folder(&at("/folder/b"), about(0o755, THEN)),
        packer.link(&at("/link"), about(0o777, BEFORE), b"file"),
        packer.device(&at("/null"), about(0o666, THEN), null),
        packer.file(&at("/private"), about(0, THEN), bytes(0)),
        packer.file(&at("/program"), about(0o755, THEN), bytes(4096)),
        packer.same_file(&at("/same"), &at("/file")),
        packer.link(&at("/to_nothing"), about(0o777, THEN), b"nothing"),
    ];
    assert!(all.iter().all(Result::is_ok), "{all:?}");
    packer
}
/// The rights and the kind of each, how many names it has, its size, its blocks, when it was written, and which device it is.
///
/// A folder's size, its names, its blocks and two of the three times are our own: `docs/linux.md` has the reasons. The rest is what
/// Linux says of such a file.
type Row = (u32, u32, u64, u64, WallTime, Device);
const NO: Device = Device::NONE;
const EACH: [(&str, Row); 11] = [
    // The packer puts five folders into each image, such as `/dev`. One more is ours.
    ("/", (0o040_755, 8, 4096, 8, THEN, NO)),
    ("/console", (0o020_600, 1, 0, 0, THEN, Device(0x501))),
    ("/fifo", (0o010_640, 1, 0, 0, THEN, NO)),
    ("/file", (0o104_644, 2, 5000, 16, THEN, NO)),
    ("/folder", (0o041_700, 4, 4096, 8, BEFORE, NO)),
    ("/link", (0o120_777, 1, 4, 8, BEFORE, NO)),
    ("/null", (0o020_666, 1, 0, 0, THEN, Device::NULL)),
    ("/private", (0o100_000, 1, 0, 0, THEN, NO)),
    ("/program", (0o100_755, 1, 4096, 8, THEN, NO)),
    ("/same", (0o104_644, 2, 5000, 16, THEN, NO)),
    ("/to_nothing", (0o120_777, 1, 7, 8, THEN, NO)),
];
/// The packer gives each file its number, and only that. So the test asks for it, and looks at it by itself.
fn info(image: u32, inode: Inode, (mode, links, size, blocks, modified, is): Row) -> FileInfo {
    let time = if modified == BEFORE {
        // 1.5 s before 1970 is half a second behind the second one before it.
        [-2_i64 as u64, 500_000_000]
    } else {
        [981_173_106, 123_456_789]
    };
    let mut two = carrick_wire::Cursor::new(bytes_of(&time));
    let time: TimeSpec = two.take().expect("two numbers");
    FileInfo {
        // Each launch has an image of its own, and 256 are before the first.
        device: Device::unnamed(0x100 + u64::from(image)),
        inode,
        mode: Mode(mode),
        links: Links(links),
        user: Uid(7),
        group: Gid(8),
        is,
        size,
        at_once: 4096,
        blocks: Blocks(blocks),
        accessed: time,
        modified: time,
        changed: time,
    }
}
/// `st_ino`, the second number.
fn inode_of(stat: &[u8]) -> Inode {
    let mut stat = carrick_wire::Cursor::new(stat);
    let _: Option<Device> = stat.take();
    stat.take().expect("a number")
}

const STAT: u32 = size_of::<StatX86>() as u32;
const STATX: u32 = size_of::<Statx>() as u32;
/// Where the answers go.
const TO: u32 = DATA + 2048;
/// Nine ways to ask about each thing, and all of them say the same, to the last byte.
#[test]
fn linux_said_it_of_each_file() {
    alone("attributes::tests::linux_said_it_of_each_file", || {
        let mut host = boot_on(1);
        let mut numbers: Vec<(&str, Inode)> = Vec::new();
        for (job, (path, its)) in (1..).zip(EACH) {
            let mut texts = Texts::default();
            let (at, empty) = (texts.at(path), texts.at(""));
            // The first descriptor is 3.
            let open = |flags| call(SYS_OPEN, [at, O_PATH | flags]);
            let follows: [(&str, &[Step], u32); 4] = [
                ("stat", &[call(SYS_STAT, [at, TO])], STAT),
                (
                    "newfstatat",
                    &[call(SYS_NEWFSTATAT, [CWD, at, TO, 0])],
                    STAT,
                ),
                ("statx", &[call(SYS_STATX, [CWD, at, 0, BASIC, TO])], STATX),
                ("fstat", &[open(0), call(SYS_FSTAT, [3, TO])], STAT),
            ];
            let itself: [(&str, &[Step], u32); 5] = [
                ("lstat", &[call(SYS_LSTAT, [at, TO])], STAT),
                (
                    "newfstatat, itself,",
                    &[call(SYS_NEWFSTATAT, [CWD, at, TO, NOFOLLOW])],
                    STAT,
                ),
                (
                    "statx, itself,",
                    &[call(SYS_STATX, [CWD, at, NOFOLLOW, BASIC, TO])],
                    STATX,
                ),
                (
                    "fstat of the link",
                    &[open(O_NOFOLLOW), call(SYS_FSTAT, [3, TO])],
                    STAT,
                ),
                (
                    "newfstatat of the descriptor",
                    &[call(SYS_NEWFSTATAT, [3, empty, TO, EMPTY_PATH])],
                    STAT,
                ),
            ];
            let leads_to = match path {
                "/link" => "/file",
                "/to_nothing" => "",
                same => same,
            };
            let what = EACH.iter().find(|(path, _)| *path == leads_to);
            let what = what.map(|(_, its)| *its);
            let write = |len| call(SYS_WRITE, [1, TO, len]);
            let mut asked: Vec<(&str, Option<Row>, u32)> = Vec::new();
            let mut steps = Vec::new();
            for (ways, what) in [(&itself[..], Some(its)), (&follows[..], what)] {
                for (name, way, len) in ways {
                    if what.is_some() {
                        steps.extend(way.iter().copied().chain([write(*len)]));
                        asked.push((name, what, *len))
                    } else if *name != "fstat" {
                        steps.extend(*way)
                    }
                }
                steps.push(call(SYS_CLOSE, [3]))
            }
            let (out, answers) = runs_in(&mut host, tree(), job, &program(&steps, &texts.0));
            let refused = answers.iter().filter(|answer| **answer < 0).count();
            let missing = if what.is_some() { 0 } else { 4 };
            assert_eq!(refused, missing, "{path}: {answers:?}");
            let mut rest = &out[..];
            for (way, what, len) in asked {
                let (said, more) = rest.split_at(len as usize);
                rest = more;
                let what = what.expect("nobody writes nothing");
                let its = if len == STAT {
                    inode_of(said)
                } else {
                    // `stx_ino`
                    let (_, from) = said.split_at(32);
                    carrick_wire::Cursor::new(from).take().expect("a number")
                };
                let want = info(job, its, what);
                let same = if len == STAT {
                    said == bytes_of(&StatX86::from(want))
                } else {
                    said == bytes_of(&Statx::from(want))
                };
                assert!(same, "{way}({path}) isn't {want:?}: {said:?}");
                // `Statx` says that itself, so the kernel and this test could be wrong together.
                let promises = len == STAT || said.starts_with(bytes_of(&BASIC));
                assert!(promises, "{way}({path}) has filled: {:?}", &said[..4]);
                let through = if way.contains("itself") || !path.starts_with("/link") {
                    path
                } else if ["stat", "newfstatat", "statx", "fstat"].contains(&way) {
                    leads_to
                } else {
                    path
                };
                match numbers.iter().find(|(known, _)| *known == through) {
                    Some((_, same)) => assert_eq!(its, *same, "{way}({path}) is another file"),
                    None => numbers.push((through, its)),
                }
            }
            assert!(rest.is_empty())
        }
        let number = |path| numbers.iter().find(|(known, _)| *known == path);
        let [file, same] = ["/file", "/same"].map(|path| number(path).expect("it's there").1);
        assert_eq!(file, same, "two names of one file");
        let mut all: Vec<_> = numbers.iter().map(|(_, Inode(nr))| *nr).collect();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), EACH.len() - 1, "all others are others");
        assert!(!all.contains(&0), "nobody has number 0");
        stop(host)
    })
}
/// `cp` stops if the file that it has opened isn't the one that `stat` has found.
#[test]
fn an_open_device_is_the_file_that_was_there() {
    alone(
        "attributes::tests::an_open_device_is_the_file_that_was_there",
        || {
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let (null, file, folder) = (texts.at("/null"), texts.at("/file"), texts.at("/folder"));
            let write = call(SYS_WRITE, [1, TO, STAT]);
            let both = |path| {
                [
                    call(SYS_STAT, [path, TO]),
                    write,
                    call(SYS_OPEN, [path, 0]),
                    call(SYS_FSTAT, [3, TO]),
                    write,
                    call(SYS_CLOSE, [3]),
                ]
            };
            let steps = [both(null), both(file), both(folder)].concat();
            let (out, _) = runs_in(&mut host, tree(), 1, &program(&steps, &texts.0));
            let (said, rest) = out.as_chunks::<{ 2 * STAT as usize }>();
            assert!(said.len() == 3 && rest.is_empty());
            for (path, both) in ["/null", "/file", "/folder"].iter().zip(said) {
                let (closed, open) = both.split_at(STAT as usize);
                assert_eq!(closed, open, "stat({path}), and fstat of the open one")
            }
            stop(host)
        },
    )
}

/// `st_dev` is what tells files of two images apart that have the same number, such as their roots. In one image it's the same for all.
#[test]
fn each_image_is_a_device() {
    alone("attributes::tests::each_image_is_a_device", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let (root, file) = (texts.at("/"), texts.at("/folder/a"));
        let write = call(SYS_WRITE, [1, TO, STAT]);
        let steps = [root, file].map(|path| [call(SYS_STAT, [path, TO]), write]);
        let steps = program(&steps.concat(), &texts.0);
        let mut devices = Vec::new();
        for (job, which) in (1..).zip(["the first image", "the second image"]) {
            let (out, _) = runs_in(&mut host, tree(), job, &steps);
            let (said, rest) = out.as_chunks::<{ STAT as usize }>();
            assert!(rest.is_empty());
            let device =
                |stat: &[u8; STAT as usize]| carrick_wire::Cursor::new(stat).take::<Device>();
            let [root, file] = said else {
                panic!("two answers")
            };
            assert_eq!(device(root), device(file), "all of {which}");
            let own = device(root).expect("a device");
            assert!(!devices.contains(&own), "{which} is the device {own:?} too");
            devices.push(own)
        }
        stop(host)
    })
}

/// Each mode from 0 to 7: 1 is to run it, 2 to write it, 4 to read it. Linux 6.12.115 said all of these, on a root that can only be
/// read. 8 is EINVAL for each, whatever is there.
#[test]
fn linux_said_who_may_what() {
    alone("attributes::tests::linux_said_who_may_what", || {
        let mut host = boot_on(1);
        let (yes, run, root) = (0, no(Errno::EACCES), no(Errno::EROFS));
        let a_file = [yes, run, root, run, yes, run, root, run];
        let a_folder = [yes, yes, root, root, yes, yes, root, root];
        let a_device = [yes, run, yes, run, yes, run, yes, run];
        let (nothing, no_folder) = ([no(Errno::ENOENT); 8], [no(Errno::ENOTDIR); 8]);
        let mut texts = Texts::default();
        let empty = texts.at("");
        let modes = |path| {
            let at = texts.at(path);
            (0..9).map(move |mode| call(SYS_ACCESS, [at, mode]))
        };
        let all = [
            ("/file", a_file),
            ("/private", a_file),
            ("/program", a_folder),
            ("/folder", a_folder),
            ("/", a_folder),
            ("/link", a_file),
            ("/null", a_device),
            ("/fifo", a_device),
            ("/to_nothing", nothing),
            ("/file/", no_folder),
            ("/null/", no_folder),
        ];
        let steps: Vec<_> = all.iter().map(|(path, _)| *path).flat_map(modes).collect();
        let (_, answers) = runs_in(&mut host, tree(), 1, &program(&steps, &texts.0));
        for ((path, want), said) in all.iter().zip(answers.chunks(9)) {
            assert_eq!(said[..8], *want, "{path}");
            assert_eq!(said[8], no(Errno::EINVAL), "{path} with mode 8")
        }

        // The same of descriptors: the null device, the output, both ends of a pipe, and a file.
        let mut texts_too = texts;
        let (file, pipe) = (texts_too.at("/file"), DATA + 1024);
        let mut steps = vec![
            call(SYS_PIPE, [pipe]),
            call(SYS_OPEN, [file, 0]),
            call(SYS_OPEN, [file, O_PATH]),
        ];
        let all = [
            (0, a_device),
            (1, a_device),
            (3, a_device),
            (4, a_device),
            (5, a_file),
            (6, a_file),
            (CWD, a_folder),
        ];
        for (fd, _) in all {
            steps.extend((0..8).map(|mode| call(SYS_FACCESSAT2, [fd, empty, mode, EMPTY_PATH])))
        }
        let (_, answers) = runs_in(&mut host, tree(), 2, &program(&steps, &texts_too.0));
        assert_eq!(answers[..3], [0, 5, 6]);
        for ((fd, want), said) in all.iter().zip(answers[3..].chunks(8)) {
            assert_eq!(said, want, "descriptor {}", fd.cast_signed())
        }
        stop(host)
    })
}

/// Each call with one mistake or two, and which of them Linux names. Its answers are in the records of `whatfiles` and `readonly
/// access`, or 6.12.115 has given them.
#[test]
fn which_mistake_comes_first() {
    alone("attributes::tests::which_mistake_comes_first", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [file, nothing, empty, link] =
            ["/file", "/nothing", "", "/to_nothing"].map(|path| texts.at(path));
        /// The page behind the program's data.
        const HOLE: u32 = DATA + 4096;
        const FILE: u32 = 3;
        const MISSING: u32 = 99;
        const NOBODY: u32 = u32::MAX;
        const NULL: u32 = 0;
        let (access, access_from) = (
            |path, mode, flags| call(SYS_FACCESSAT2, [CWD, path, mode, flags]),
            |fd, path, mode| call(SYS_FACCESSAT, [fd, path, mode]),
        );
        let stat = |fd, path, flags| call(SYS_NEWFSTATAT, [fd, path, TO, flags]);
        let statx = |fd, path, flags, mask, to| call(SYS_STATX, [fd, path, flags, mask, to]);
        const LAST_BIT: u32 = 1 << 31;
        let [bad, fault, missing, invalid, not_a_folder, read_only] = [
            Errno::EBADF,
            Errno::EFAULT,
            Errno::ENOENT,
            Errno::EINVAL,
            Errno::ENOTDIR,
            Errno::EROFS,
        ]
        .map(no);
        let rows = [
            ("a file", call(SYS_OPEN, [file, 0]), FILE.into()),
            ("stat: no text", call(SYS_STAT, [HOLE, TO]), fault),
            ("stat: null", call(SYS_STAT, [NULL, TO]), fault),
            ("stat: empty", call(SYS_STAT, [empty, TO]), missing),
            ("stat: no place", call(SYS_STAT, [file, HOLE]), fault),
            ("stat: neither", call(SYS_STAT, [nothing, HOLE]), missing),
            ("lstat: a link", call(SYS_LSTAT, [link, TO]), 0),
            ("fstat: not open", call(SYS_FSTAT, [MISSING, HOLE]), bad),
            ("fstat: no place", call(SYS_FSTAT, [FILE, HOLE]), fault),
            ("newfstatat: every flag", stat(CWD, file, 0x6900), 0),
            ("another one", stat(CWD, nothing, 0x400), invalid),
            ("one more", stat(CWD, nothing, 0x200), invalid),
            ("an unknown one", stat(CWD, HOLE, 1), invalid),
            ("empty", stat(FILE, empty, 0), missing),
            ("empty, and it may", stat(FILE, empty, EMPTY_PATH), 0),
            ("null, and it may", stat(FILE, NULL, EMPTY_PATH), 0),
            // Linux 7.0 doesn't look at the flag in these: #4936.
            (
                "empty, and an unknown flag",
                stat(FILE, empty, EMPTY_PATH | 1),
                invalid,
            ),
            (
                "null, and another one",
                stat(FILE, NULL, EMPTY_PATH | 0x400),
                invalid,
            ),
            (
                "statx: empty, and that",
                statx(FILE, empty, EMPTY_PATH | 0x400, BASIC, TO),
                invalid,
            ),
            (
                "statx: null, and that",
                statx(FILE, NULL, EMPTY_PATH | 0x400, BASIC, TO),
                invalid,
            ),
            (
                "statx: not open, and that",
                statx(MISSING, empty, EMPTY_PATH | 0x400, BASIC, TO),
                invalid,
            ),
            ("null", stat(FILE, NULL, 0), fault),
            ("the folder", stat(CWD, empty, EMPTY_PATH), 0),
            ("not open", stat(MISSING, empty, EMPTY_PATH), bad),
            ("no descriptor", stat(NOBODY, empty, EMPTY_PATH), bad),
            ("null, not open", stat(MISSING, NULL, EMPTY_PATH), bad),
            ("from the root", stat(MISSING, file, 0), 0),
            ("in a file", stat(FILE, link + 1, 0), not_a_folder),
            ("and it may", stat(FILE, link + 1, EMPTY_PATH), not_a_folder),
            ("statx: flags", statx(CWD, file, 0x3900, BASIC, TO), 0),
            ("another", statx(CWD, file, 0x4000, BASIC, TO), 0),
            ("both", statx(CWD, nothing, 0x6000, BASIC, TO), invalid),
            ("unknown", statx(CWD, HOLE, 1, BASIC, TO), invalid),
            ("no field", statx(CWD, file, 0, 0, TO), 0),
            ("all but one", statx(CWD, file, 0, !LAST_BIT, TO), 0),
            ("that one", statx(CWD, nothing, 0, LAST_BIT, TO), invalid),
            ("neither", statx(CWD, nothing, 0, BASIC, HOLE), missing),
            ("no place", statx(CWD, file, 0, BASIC, HOLE), fault),
            ("null", statx(FILE, NULL, EMPTY_PATH, BASIC, TO), 0),
            ("access: a link", access(link, 0, NOFOLLOW), 0),
            ("run it", access(link, 1, NOFOLLOW), 0),
            ("write it", access(link, 2, NOFOLLOW), read_only),
            ("as whom", access(file, 2, 0x200), read_only),
            ("unknown", access(nothing, 0, 1), invalid),
            ("stat's", access(file, 0, 0x800), invalid),
            ("a mode", access(nothing, 8, 0), invalid),
            ("empty", access(empty, 0, 0), missing),
            ("null, and it may", access(NULL, 0, EMPTY_PATH), fault),
            ("not open", access_from(MISSING, link + 1, 0), bad),
            ("from the root", access_from(MISSING, file, 0), 0),
            ("no text", access_from(CWD, HOLE, 0), fault),
            ("nor a mode", access_from(CWD, HOLE, 8), invalid),
        ];
        let steps = rows.map(|(_, step, _)| step);
        let (_, answers) = runs_in(&mut host, tree(), 1, &program(&steps, &texts.0));
        for ((what, _, want), said) in rows.iter().zip(&answers) {
            assert_eq!(said, want, "{what}")
        }
        assert_eq!(answers.len(), rows.len());
        stop(host)
    })
}

/// An image says of a device which one it is, and only Linux's half of the kernel understands that. If it names no kind, one that
/// has a word of its own in the image, or more than the 16 bits of a mode, the image is damaged. So that is EIO, and a list ends in
/// front of it.
#[test]
fn a_device_of_no_kind_is_damage() {
    alone("attributes::tests::a_device_of_no_kind_is_damage", || {
        let of_a = |kind| Mode(0o600).of_a(kind);
        let [damaged, fine, unwritten] = [no(Errno::EIO), 0, no(Errno::ENXIO)];
        let rows = [
            (of_a(FileKind::Pipe), fine),
            (of_a(FileKind::Characters), fine),
            (of_a(FileKind::Blocks), fine),
            (Mode(0o600), damaged),
            (of_a(FileKind::Folder), damaged),
            (of_a(FileKind::File), damaged),
            (of_a(FileKind::Link), damaged),
            (of_a(FileKind::Socket), fine),
            (Mode(0o170_600), damaged),
            (Mode(1 << 16 | of_a(FileKind::Characters).0), damaged),
            (Mode(1 << 31 | of_a(FileKind::Pipe).0), damaged),
        ];
        let (user, group, mode) = (Uid(7), Gid(8), Mode(0o600));
        // Each device has a number of its own, by which the test finds it in the image.
        let device = |n: usize| Device(0x700 + n as u64);
        let mut packer = Packer::new();
        for n in 0..rows.len() {
            let about = About {
                user,
                group,
                mode,
                modified: THEN,
            };
            let at = |path| TreePath::new(path).expect("a path");
            let folder = packer.folder(&at(format!("/{n}")), about);
            let it = packer.device(&at(format!("/{n}/it")), about, Special::Blocks(device(n)));
            folder.and(it).expect("they are new")
        }
        let mut texts = Texts::default();
        let ask = (0..rows.len()).flat_map(|n| {
            let [folder, it] = [format!("/{n}"), format!("/{n}/it")].map(|path| texts.at(&path));
            [
                call(SYS_LSTAT, [it, TO]),
                call(SYS_STATX, [CWD, it, NOFOLLOW, BASIC, TO]),
                call(SYS_ACCESS, [it, 0]),
                call(SYS_OPEN, [it, 0]),
                call(SYS_OPEN, [folder, 0]),
                call(SYS_GETDENTS64, [3, TO, 1000]),
                call(SYS_GETDENTS64, [3, TO, 1000]),
                call(SYS_CLOSE, [3]),
            ]
        });
        let steps: Vec<_> = ask.collect();
        let program = program(&steps, &texts.0);
        let image = packed(packer, program.files);
        let file = image.file();
        let mut bytes = vec![0; file.metadata().expect("it's ours").len() as usize];
        file.read_exact_at(&mut bytes, 0).expect("all of it");
        for (n, (says, _)) in rows.iter().enumerate() {
            let owner = |mode| Owner::new(device(n), user, group, mode);
            let packed = owner(of_a(FileKind::Blocks));
            let packed = bytes_of(&packed);
            let mut places = bytes.windows(packed.len()).enumerate();
            let place = places.find(|(_, bytes)| *bytes == packed);
            let (place, _) = place.expect("the packer wrote it");
            let done = file.write_all_at(bytes_of(&owner(*says)), place as u64);
            done.expect("it's ours")
        }

        let mut host = boot_on(1);
        let there = host.map_image(file);
        let (_, answers) = answers_of(&mut host, 1, |host| {
            launch_in(host, LINUX, Some(&there), 1, [0, 1, 0], &program.payload)
        });
        assert_eq!(answers.len(), steps.len());
        for ((Mode(mode), is), said) in rows.iter().zip(answers.chunks(8)) {
            // `.` and `..` take 24 bytes each, and so does its name.
            let want = if *is == damaged {
                [damaged, damaged, damaged, damaged, 3, 48, damaged, 0]
            } else {
                [fine, fine, fine, unwritten, 3, 72, 0, 0]
            };
            assert_eq!(said, want, "a device with the mode {mode:#o}")
        }
        stop(host)
    })
}

/// No tree that a program can reach has different times yet, so this asks the function itself.
#[test]
fn stat_tells_the_times_apart() {
    let owner = Owner::new(Device::NONE, Uid(7), Gid(8), Mode(0o644));
    let file = Attr {
        id: FileId {
            tree: carrick_files::TreeId::new(1),
            nr: 2,
        },
        kind: Kind::File,
        size: 0,
        pages: None,
        links: 1,
        times: carrick_files::Times {
            made: WallTime(SECOND),
            read: WallTime(2 * SECOND),
            written: WallTime(3 * SECOND),
            changed: WallTime(4 * SECOND),
        },
        runnable: false,
        owner: OwnerBytes::of(&owner),
    };
    let info = info_of(&file, FileSystemKind::Image).expect("it isn't damaged");
    let times = [info.accessed, info.modified, info.changed];
    let should = [2, 3, 4].map(|n| TimeSpec::from(WallTime(n * SECOND)));
    assert_eq!(times, should, "each time in its place");
}

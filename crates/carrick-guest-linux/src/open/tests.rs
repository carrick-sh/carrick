//! What open(2) finds at the end of the way.
extern crate std;

use super::*;
use crate::{
    Linux,
    calls::{DATA, F_SETFL, PAGE, Texts, boot_on, call, file, forks, no, program, runs_in},
    fifo::Fifos,
    mounting::tests::{STAT, at, image, mounted, says, with_a_root},
    names::tests::{Row, each_says, times_of},
    node::Mounts,
    paths::{
        Location,
        tests::{By, Is, Tree, in_the_kernel, root_of},
        walk,
    },
    pipe::Pipes,
    read::tests::numbers,
};
use carrick_kernel::{
    AllIdle, Cx, Exiting, Finding, Launch, Personality, Real, Roles, ThreadRole, Trouble, run,
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, FakeCpu, Host, Refuse},
    hoard::{Free, Hoard, SIZES},
    hosted::{File, boot_with, linux_files, stop},
};
use carrick_linux::{About, Contents, TreePath};
use carrick_linux_abi::{
    Aarch64, Features, FromAnyArg, Gid, LINUX, Limit, Mode, Rlimit, RootIs, Uid, X86_64, x86_64::*,
};
use carrick_mem::{Bytes, Pool, Ref, Tally};
use carrick_sync::{Alerts, At, Drain, Top};
use carrick_wire::{PersonalityName, StartError, WallTime, bytes_of};
use std::{
    iter,
    string::{String, ToString},
    sync::LazyLock,
    vec::Vec,
};

/// What Linux 7.0.14 (x86-64) said to each of the 1,024 ways to open each of these, on a root that can only be read.
///
/// For each of the 256 sets of these flags, and each of the four accesses, there is a letter in `ASKED`: the sets are counted in
/// binary, and the first flag is the lowest bit. The letter is a line of `ANSWERS`, and that has an answer for each path. #4846
/// has the program that asked.
const PATHS: [&str; 16] = [
    "file",
    "file/",
    "folder",
    "folder/",
    "nothing",
    "nothing/",
    "to_file",
    "to_file/",
    "to_folder",
    "to_folder/",
    "to_nothing",
    "to_nothing/",
    "circle",
    "circle/",
    ".",
    "/",
];
fn flags<C: Cpu>() -> [u32; 8] {
    [
        0o100,
        0o200,
        0o1000,
        C::O_DIRECTORY,
        C::O_NOFOLLOW,
        0o10_000_000,
        0o20_000_000,
        C::O_DIRECT,
    ]
}
const ANSWERS: [&str; 23] = [
    "OnOO--OnOO--llOO",
    "rndd--rndd--lldd",
    "Ondd--Ondd--lldd",
    "OdddrdOdddrdlddd",
    "rdddrdrdddrdlddd",
    "xdxdrdxdxdxdxdxx",
    "nnOO--nnOO--llOO",
    "nndd--nndd--lldd",
    "iiiiiiiiiiiiiiii",
    "OnOO--lnlOl-llOO",
    "rndd--lnldl-lldd",
    "Ondd--lnldl-lldd",
    "Odddrdldldldlddd",
    "rdddrdldldldlddd",
    "nnOO--nnnOn-nlOO",
    "nndd--nnndn-nldd",
    "OnOO--OnOOO-OlOO",
    "nnrr--nnrr--llrr",
    "nnrr--nnnrn-nlrr",
    "Onii--Onii--llii",
    "nnii--nnii--llii",
    "Onii--lnlil-llii",
    "nnii--nnnin-nlii",
];
const ASKED: [&str; 16] = [
    "abbcdeedabbcffffbbbbeeeebbbbffffghhhiiiighhhiiiihhhhiiiihhhhiiii",
    "jkklmnnmjkklffffkkkknnnnkkkkffffopppiiiiopppiiiippppiiiippppiiii",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaagggggggggggggggggggggggggggggggg",
    "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqoooooooooooooooooooooooooooooooo",
    "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiirrriiiiirrriiiiirrriiiiirrriiii",
    "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiisssiiiiisssiiiiisssiiiiisssiiii",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaagggggggggggggggggggggggggggggggg",
    "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqoooooooooooooooooooooooooooooooo",
    "tbbcdeedtbbcffffbbbbeeeebbbbffffuhhhiiiiuhhhiiiihhhhiiiihhhhiiii",
    "vkklmnnmvkklffffkkkknnnnkkkkffffwpppiiiiwpppiiiippppiiiippppiiii",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaagggggggggggggggggggggggggggggggg",
    "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqoooooooooooooooooooooooooooooooo",
    "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiirrriiiiirrriiiiirrriiiiirrriiii",
    "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiisssiiiiisssiiiiisssiiiiisssiiii",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaagggggggggggggggggggggggggggggggg",
    "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqoooooooooooooooooooooooooooooooo",
];
fn letter(answer: &Result<OpenFile<Fake>, Early>) -> char {
    match answer {
        Ok(_) => 'O',
        Err(Early::Refused(why)) => match *why {
            Errno::EROFS => 'r',
            Errno::EISDIR => 'd',
            Errno::ENOTDIR => 'n',
            Errno::ENOENT => '-',
            Errno::EEXIST => 'x',
            Errno::ELOOP => 'l',
            Errno::EINVAL => 'i',
            why => panic!("nobody has said {why:?}"),
        },
        Err(Early::NoMemory(_) | Early::Unwritten | Early::Dying | Early::Again | Early::Moved) => {
            panic!("there is no answer")
        }
    }
}
#[test]
#[cfg_attr(miri, ignore = "it takes Miri minutes")]
fn open_says_what_linux_said() {
    let tree = [
        ("file", Is::File),
        ("folder", Is::Folder),
        ("to_file", Is::Link("file")),
        ("to_folder", Is::Link("folder")),
        ("to_nothing", Is::Link("nothing")),
        ("circle", Is::Link("circle")),
    ];
    let tree: Tree = tree.map(|(path, is)| (path.to_string(), is)).into();
    fn one<C: Cpu>(
        by: &mut By<'_, '_, '_>,
        mounts: &Mounts<Fake>,
        from: &Location<Fake>,
        path: &str,
        raw: u32,
    ) -> char {
        let flags = OpenFlags::<C>::from_any_arg(raw.into());
        let Some(how) = How::of(flags) else {
            return 'i';
        };
        let path = by.path(path);
        letter(&match walk(by, mounts, from.clone(), &path, last(how)) {
            Ok(found) => opened(found, how, flags).map(|end| match end {
                AtTheEnd::Open(file) => file,
                AtTheEnd::Pipe(..) => panic!("no name here is a pipe"),
            }),
            Err(why) => Err(by.early(why)),
        })
    }
    in_the_kernel("open::tests::open_says_what_linux_said", |by| {
        let mounts = root_of(&tree, |_| 0o700);
        let root = mounts.root();
        let from = Location {
            folder: root.clone(),
            root,
        };
        let asked = ASKED.iter().flat_map(|line| line.bytes());
        for (n, line) in (0u32..).zip(asked) {
            let should = ANSWERS[usize::from(line - b'a')];
            let (set, access) = (n / 4, n % 4);
            let raw = |flags: [u32; 8]| {
                let its = (0..8).filter(|bit| set >> bit & 1 != 0);
                its.fold(access, |all, bit| all | flags[bit as usize])
            };
            for (path, should) in PATHS.iter().zip(should.chars()) {
                let x86 = one::<X86_64>(by, &mounts, &from, path, raw(flags::<X86_64>()));
                let arm = one::<Aarch64>(by, &mounts, &from, path, raw(flags::<Aarch64>()));
                let what = std::format!("{path}, set {set:#010b}, access {access}");
                assert_eq!((x86, arm), (should, should), "{what}");
            }
        }
    })
}

/// No descriptor has that number.
const NOBODY: u32 = 99;
const HERE: u32 = (-100i32).cast_unsigned();
/// The first file that is opened.
const FILE: u32 = 3;
/// Below everything that a program can have.
const NOWHERE: u32 = 8;

/// Each case has two mistakes, or something that would be one elsewhere. The one that open(2) looks for first is the answer:
/// its flags, its path's text, a free number, where it begins, each name, and what is there. That is Linux 6.12's order, and
/// 6.12.115 has said so. 7.0.14 looks for the number before the text. Carrick does as 6.12 for now.
#[test]
fn the_first_mistake_wins() {
    const CREAT: u32 = 0o100;
    /// A new folder, which `open` can't make.
    const ODD: u32 = CREAT | 0o200_000;
    const NOFILE: u32 = 7;
    alone("open::tests::the_first_mistake_wins", || {
        let mut texts = Texts::default();
        let limits = [3, 1024].map(|soft| Rlimit {
            soft: Limit(soft),
            hard: Limit(1024),
        });
        texts.0.extend(bytes_of(&limits));
        let limit = |which: u32| {
            let at = DATA + which * size_of::<Rlimit>() as u32;
            call(SYS_PRLIMIT64, [0, NOFILE, at, 0])
        };
        let paths = [
            "",
            "numbers",
            "/numbers",
            "numbers/x",
            "nothing/x",
            "folder/new",
            "folder/",
            "../numbers",
        ];
        let [
            empty,
            file,
            rooted,
            in_a_file,
            in_nothing,
            new,
            folder,
            beside,
        ] = paths.map(|path| texts.at(path));
        let name = "x".repeat(256);
        let longest_name = texts.at(&name);
        let long_folder = texts.at(&(name + "/"));
        let too_long = texts.at(&"x/".repeat(2048));
        let open = |from, path, flags| call(SYS_OPENAT, [from, path, flags]);
        let all = [
            ("a file", open(HERE, file, 0), Ok(FILE)),
            ("flags, text", open(HERE, NOWHERE, ODD), Err(Errno::EINVAL)),
            ("flags, begin", open(NOBODY, file, ODD), Err(Errno::EINVAL)),
            ("text, begin", open(NOBODY, NOWHERE, 0), Err(Errno::EFAULT)),
            (
                "an empty path, begin",
                open(NOBODY, empty, 0),
                Err(Errno::ENOENT),
            ),
            ("an empty path", open(HERE, empty, 0), Err(Errno::ENOENT)),
            (
                "a long path, begin",
                open(NOBODY, too_long, 0),
                Err(Errno::ENAMETOOLONG),
            ),
            (
                "begin, name",
                open(NOBODY, in_nothing, 0),
                Err(Errno::EBADF),
            ),
            (
                "no number at all",
                open(u32::MAX, file, 0),
                Err(Errno::EBADF),
            ),
            ("begin in a file", open(FILE, new, 0), Err(Errno::ENOTDIR)),
            ("/numbers, begin", open(NOBODY, rooted, 0), Ok(FILE + 1)),
            (
                "/numbers, no number",
                open(u32::MAX, rooted, 0),
                Ok(FILE + 2),
            ),
            (
                "name, new",
                open(HERE, in_a_file, CREAT),
                Err(Errno::ENOTDIR),
            ),
            (
                "no folder, new",
                open(HERE, in_nothing, CREAT),
                Err(Errno::ENOENT),
            ),
            (
                "a slash, new",
                open(HERE, folder, CREAT),
                Err(Errno::EISDIR),
            ),
            (
                "a slash, a long name",
                open(HERE, long_folder, CREAT),
                Err(Errno::EISDIR),
            ),
            (
                "a long name, new",
                open(HERE, longest_name, CREAT),
                Err(Errno::ENAMETOOLONG),
            ),
            ("new", open(HERE, new, CREAT), Err(Errno::EROFS)),
            ("fewer files", limit(0), Ok(0)),
            ("flags, number", open(HERE, file, ODD), Err(Errno::EINVAL)),
            ("text, number", open(HERE, NOWHERE, 0), Err(Errno::EFAULT)),
            (
                "an empty path, number",
                open(HERE, empty, 0),
                Err(Errno::ENOENT),
            ),
            ("number, begin", open(NOBODY, file, 0), Err(Errno::EMFILE)),
            (
                "number, name",
                open(HERE, in_nothing, 0),
                Err(Errno::EMFILE),
            ),
            ("number, new", open(HERE, new, CREAT), Err(Errno::EMFILE)),
            ("more files", limit(1), Ok(0)),
            (
                "a number that nobody took",
                open(HERE, file, 0),
                Ok(FILE + 3),
            ),
            ("a folder", open(HERE, folder, 0), Ok(FILE + 4)),
            ("begin in a folder", open(FILE + 4, beside, 0), Ok(FILE + 5)),
        ];
        let steps = all.map(|(_, step, _)| step);
        let mut host = boot_on(1);
        let image = numbers(512);
        let (_, answers) = runs_in(&mut host, image, 1, &program(&steps, &texts.0));
        assert_eq!(answers.len(), all.len());
        for ((what, _, want), answer) in all.into_iter().zip(answers) {
            assert_eq!(answer, want.map_or_else(no, i64::from), "{what}")
        }
        stop(host)
    })
}

/// Linux 7.0.14 (x86-64) said the same to each of these.
#[test]
fn a_program_goes_into_a_folder_and_reads_a_link() {
    /// `O_PATH` and `O_NOFOLLOW`
    const THE_LINK: u32 = 0o10_400_000;
    alone(
        "open::tests::a_program_goes_into_a_folder_and_reads_a_link",
        || {
            let mut texts = Texts::default();
            let to = DATA + 1024;
            let paths = [
                "",
                "numbers",
                "nothing",
                "to_folder",
                "/to_folder",
                "to_folder/",
                "../numbers",
            ];
            let [empty, file, nothing, link, rooted, slash, beside] =
                paths.map(|path| texts.at(path));
            let chdir = |path| call(SYS_CHDIR, [path]);
            let getcwd = |to, len| call(SYS_GETCWD, [to, len]);
            let readlink = |path, to, len| call(SYS_READLINK, [path, to, len]);
            let readlinkat = |from, path| call(SYS_READLINKAT, [from, path, to, 100]);
            let shows = |len| call(SYS_WRITE, [1, to, len]);
            let all = [
                ("the root", getcwd(to, 2), Ok(2)),
                ("too little room", getcwd(NOWHERE, 1), Err(Errno::ERANGE)),
                (
                    "room at a bad address",
                    getcwd(NOWHERE, 2),
                    Err(Errno::EFAULT),
                ),
                ("into nothing", chdir(nothing), Err(Errno::ENOENT)),
                ("into a file", chdir(file), Err(Errno::ENOTDIR)),
                ("an empty path", chdir(empty), Err(Errno::ENOENT)),
                ("a bad path", chdir(NOWHERE), Err(Errno::EFAULT)),
                ("a file here", call(SYS_OPEN, [file, 0]), Ok(FILE)),
                ("through a link", chdir(link), Ok(0)),
                ("where it led", getcwd(to, 100), Ok(8)),
                ("its text", shows(8), Ok(8)),
                (
                    "no file here",
                    call(SYS_OPEN, [file, 0]),
                    Err(Errno::ENOENT),
                ),
                ("a mistake", chdir(nothing), Err(Errno::ENOENT)),
                ("changes nothing", getcwd(to, 8), Ok(8)),
                ("beside it", call(SYS_OPEN, [beside, 0]), Ok(FILE + 1)),
                ("a link", readlink(rooted, to, 100), Ok(6)),
                ("its way", shows(6), Ok(6)),
                ("a part of it", readlink(rooted, to, 3), Ok(3)),
                ("no room", readlink(nothing, to, 0), Err(Errno::EINVAL)),
                ("no link", readlink(beside, NOWHERE, 9), Err(Errno::EINVAL)),
                (
                    "a link at a bad address",
                    readlink(rooted, NOWHERE, 9),
                    Err(Errno::EFAULT),
                ),
                ("no such link", readlink(link, to, 9), Err(Errno::ENOENT)),
                ("back", call(SYS_CHDIR, [texts.at("..")]), Ok(0)),
                ("a slash", readlink(slash, to, 9), Err(Errno::EINVAL)),
                ("nothing's way", readlink(empty, to, 9), Err(Errno::ENOENT)),
                (
                    "a link's place",
                    call(SYS_OPEN, [link, THE_LINK]),
                    Ok(FILE + 2),
                ),
                ("its own way", readlinkat(FILE + 2, empty), Ok(6)),
                (
                    "a file's own way",
                    readlinkat(FILE, empty),
                    Err(Errno::ENOENT),
                ),
                ("nobody's way", readlinkat(NOBODY, empty), Err(Errno::EBADF)),
                (
                    "the folder's own way",
                    readlinkat(HERE, empty),
                    Err(Errno::ENOENT),
                ),
                ("a link from here", readlinkat(HERE, link), Ok(6)),
                (
                    "a link from a file",
                    readlinkat(FILE, link),
                    Err(Errno::ENOTDIR),
                ),
            ];
            let steps = all.map(|(_, step, _)| step);
            let mut host = boot_on(1);
            let image = numbers(512);
            let (out, answers) = runs_in(&mut host, image, 1, &program(&steps, &texts.0));
            assert_eq!(answers.len(), all.len());
            for ((what, _, want), answer) in all.into_iter().zip(answers) {
                assert_eq!(answer, want.map_or_else(no, i64::from), "{what}")
            }
            assert_eq!(out, b"/folder\0folder");
            stop(host)
        },
    )
}
/// fchdir(2). Linux 6.12.115 (x86-64) said the same to each of these.
#[test]
fn an_open_folder_is_a_place_to_go() {
    const PLACE: u32 = 0o10_000_000;
    const THE_LINK: u32 = PLACE | 0o400_000;
    alone("open::tests::an_open_folder_is_a_place_to_go", || {
        let mut texts = Texts::default();
        let to = DATA + 1024;
        let [file, folder, link, up] =
            ["/numbers", "/folder", "/to_folder", ".."].map(|path| texts.at(path));
        let fchdir = |fd| call(SYS_FCHDIR, [fd]);
        let getcwd = call(SYS_GETCWD, [to, 100]);
        let opens = [
            (file, 0),
            (file, PLACE),
            (link, THE_LINK),
            (folder, 0),
            (folder, PLACE),
        ];
        let opens = opens.map(|(path, flags)| call(SYS_OPEN, [path, flags]));
        let up = call(SYS_CHDIR, [up]);
        let all = [
            ("nobody", fchdir(NOBODY), Err(Errno::EBADF)),
            ("a stream", fchdir(1), Err(Errno::ENOTDIR)),
            ("a file", fchdir(FILE), Err(Errno::ENOTDIR)),
            ("a file's place", fchdir(FILE + 1), Err(Errno::ENOTDIR)),
            ("a link's place", fchdir(FILE + 2), Err(Errno::ENOTDIR)),
            ("still at the root", getcwd, Ok(2)),
            ("a folder", fchdir(FILE + 3), Ok(0)),
            ("in the folder", getcwd, Ok(8)),
            ("nobody again", fchdir(NOBODY), Err(Errno::EBADF)),
            ("still in the folder", getcwd, Ok(8)),
            ("up", up, Ok(0)),
            ("at the root", getcwd, Ok(2)),
            ("only its place", fchdir(FILE + 4), Ok(0)),
            ("closed", call(SYS_CLOSE, [FILE + 4]), Ok(0)),
            ("in the folder that was closed", getcwd, Ok(8)),
        ];
        let steps: Vec<_> = opens
            .into_iter()
            .chain(all.map(|(_, step, _)| step))
            .collect();
        let mut host = boot_on(1);
        let image = numbers(512);
        let (_, answers) = runs_in(&mut host, image, 1, &program(&steps, &texts.0));
        let (opened, answers) = answers.split_at(opens.len());
        let fds: Vec<_> = (FILE..).take(opens.len()).map(i64::from).collect();
        assert_eq!(opened, fds);
        assert_eq!(answers.len(), all.len());
        for ((what, _, want), answer) in all.into_iter().zip(answers) {
            assert_eq!(*answer, want.map_or_else(no, i64::from), "{what}")
        }
        stop(host)
    })
}
/// A child goes its own way, and a new program is where the old one was: chdir(2), "NOTES".
#[test]
fn a_child_and_a_new_program_have_the_folder() {
    alone(
        "open::tests::a_child_and_a_new_program_have_the_folder",
        || {
            let mut texts = Texts::default();
            // A list that ends at once.
            texts.0.extend([0; 8]);
            let to = DATA + 1024;
            let [folder, up, other] = ["folder", "..", "/other"].map(|path| texts.at(path));
            let shows = [call(SYS_GETCWD, [to, 100]), call(SYS_WRITE, [1, to, 8])];
            let chdir = |path| call(SYS_CHDIR, [path]);
            let child = [&shows[..], &[chdir(up)]].concat();
            let parent = [
                call(SYS_WAIT4, [u32::MAX, 0, 0, 0]),
                call(SYS_EXECVE, [other, DATA, DATA]),
            ];
            let steps = [&[chdir(folder)][..], &forks(&child, &parent)].concat();
            let (first, second) = (file(&steps, &texts.0), file(&shows, &[]));
            let second = File {
                path: c"/other",
                ..File::unnamed(&second)
            };
            let program = linux_files(Features::default(), &[File::unnamed(&first), second]);
            let mut host = boot_on(2);
            let image = numbers(512);
            let (out, answers) = runs_in(&mut host, image, 1, &program);
            assert_eq!(out, b"/folder\0/folder\0", "{answers:?}");
            stop(host)
        },
    )
}
/// fcntl(2) and poll(2). Linux 7.0.14 (x86-64) said the same to each of these.
#[test]
fn an_open_file_knows_its_flags() {
    const LARGEFILE: u32 = 0o100_000;
    /// `F_SETFL` changes these four: `O_APPEND`, `O_NONBLOCK`, `O_DIRECT` and `O_NOATIME`.
    const CHANGE: u32 = 0o1_046_000;
    /// `O_ASYNC`, and the bit that `O_SYNC` has more than `O_DSYNC`.
    const STAY: u32 = 0o4_020_000;
    const DATA_SYNC: u32 = 0o10_000;
    /// `O_NOCTTY`, `O_CREAT`, and one that nobody knows.
    const FORGOTTEN: u32 = 0o500 | 1 << 30;
    /// `O_DIRECTORY` and `O_NOFOLLOW`
    const FOLDER: u32 = 0o600_000;
    const PLACE: u32 = 0o10_000_000;
    /// IN, OUT, RDNORM and WRNORM
    const READY: u16 = 0x145;
    const NVAL: u16 = 0x20;
    alone("open::tests::an_open_file_knows_its_flags", || {
        let mut texts = Texts::default();
        let polled = |found: [u16; 3]| {
            let mut fd = u64::from(FILE)..;
            let one =
                |found| (u64::from(found) << 16 | u64::from(READY)) << 32 | fd.next().unwrap();
            bytes_of(&found.map(one)).to_vec()
        };
        texts.0.extend(polled([0; 3]));
        let [file, folder] = ["numbers", "folder"].map(|path| texts.at(path));
        let open = |path, flags| call(SYS_OPEN, [path, flags]);
        let get = |n| call(SYS_FCNTL, [FILE + n, 3, 0]);
        let set = |n, flags| call(SYS_FCNTL, [FILE + n, F_SETFL, flags]);
        let of_a_file = LARGEFILE | STAY | DATA_SYNC;
        let all = [
            ("a file", open(file, CHANGE | STAY | FORGOTTEN), Ok(FILE)),
            ("as it was opened", get(0), Ok(of_a_file | CHANGE)),
            ("without the four", set(0, 0), Ok(0)),
            ("the others stay", get(0), Ok(of_a_file)),
            ("with them, and more", set(0, CHANGE | FOLDER | 1), Ok(0)),
            ("only they came", get(0), Ok(of_a_file | CHANGE)),
            ("a folder", open(folder, FOLDER), Ok(FILE + 1)),
            ("a folder's", get(1), Ok(LARGEFILE | FOLDER)),
            ("no page cache", set(1, 0o40_000), Err(Errno::EINVAL)),
            (
                "a place",
                open(folder, PLACE | FOLDER | CHANGE | STAY),
                Ok(FILE + 2),
            ),
            ("a place's", get(2), Ok(PLACE | FOLDER)),
            ("all three", call(SYS_POLL, [DATA, 3, 0]), Ok(3)),
            ("what poll says", call(SYS_WRITE, [1, DATA, 24]), Ok(24)),
        ];
        let steps = all.map(|(_, step, _)| step);
        let mut host = boot_on(1);
        let image = numbers(512);
        let (out, answers) = runs_in(&mut host, image, 1, &program(&steps, &texts.0));
        assert_eq!(answers.len(), all.len());
        for ((what, _, want), answer) in all.into_iter().zip(answers) {
            assert_eq!(answer, want.map_or_else(no, i64::from), "{what}")
        }
        assert_eq!(out, polled([READY, READY, NVAL]), "what poll says");
        stop(host)
    })
}

const RAM: u64 = if cfg!(miri) { 14 << 20 } else { 64 << 20 };

/// The next open(2) or truncate(2) finds no frame, and of pieces of the heap of this size only so many. Of all others there are enough.
static SHORT: std::sync::Mutex<Option<(usize, usize)>> = std::sync::Mutex::new(None);
/// A personality whose opens run short of memory.
struct ShortOpen {
    linux: Linux<Real<FakeCpu>>,
    threads: Pool<ShortThread>,
}
struct ShortThread(Ref<dyn ThreadRole<Real<FakeCpu>>>);
impl carrick_mem::Pooled for ShortThread {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl carrick_kernel::Named for ShortOpen {
    const NAME: PersonalityName = LINUX;
}
impl Personality<Real<FakeCpu>> for ShortOpen {
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<Real<FakeCpu>>,
    ) -> Result<Roles<Real<FakeCpu>>, StartError> {
        let Roles { process, thread } = self.linux.admit(at, what)?;
        let thread = Ref::new(at, &self.threads, ShortThread(thread))?;
        let thread = carrick_mem::as_dyn!(thread, dyn ThreadRole<Real<FakeCpu>>);
        Ok(Roles { process, thread })
    }
    fn audit(&self, idle: &mut AllIdle<'_, Real<FakeCpu>>) -> Result<(), Finding> {
        self.linux.audit(idle)
    }
}
impl ThreadRole<Real<FakeCpu>> for ShortThread {
    fn load(
        &self,
        cx: &mut Cx<'_, Real<FakeCpu>>,
        payload: &Bytes<Real<FakeCpu>>,
    ) -> Result<(), StartError> {
        self.0.load(cx, payload)
    }
    fn syscall(&self, cx: &mut Cx<'_, Real<FakeCpu>>, imm: u16) {
        let may_be_short = matches!(cx.regs().number(), SYS_OPEN | SYS_TRUNCATE);
        let short = may_be_short.then(|| SHORT.lock().unwrap().take()).flatten();
        let Some(pieces) = short else {
            return self.0.syscall(cx, imm);
        };
        let mut all = Hoard::<Real<FakeCpu>>::new(&mut cx.at, RAM);
        all.stocks_up(&mut cx.at);
        all.leave(&mut cx.at, Free::Apart(0), None, Some(pieces));
        self.0.syscall(cx, imm);
        all.give_back(&mut cx.at);
    }
    fn trouble(&self, cx: &mut Cx<'_, Real<FakeCpu>>, trouble: Trouble) {
        self.0.trouble(cx, trouble)
    }
    fn attention(&self, cx: &mut Cx<'_, Real<FakeCpu>>, alerts: Alerts) {
        self.0.attention(cx, alerts)
    }
    fn ending(&self, cx: &mut Exiting<'_, Real<FakeCpu>>) {
        self.0.ending(cx)
    }
}
fn boots_short() -> Host {
    boot_with(1, RAM, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            let (linux, threads) = (Linux::new(kinds, at)?, Pool::new::<Real<FakeCpu>>());
            kinds.add(at, ShortOpen { linux, threads })
        })
    })
}
/// A failed `open` — whether for a path/flag error or for want of memory after reserving its
/// descriptor number — always returns the number to the table.
#[test]
fn a_failed_open_leaves_no_number_behind() {
    const O_WRONLY: u32 = 1;
    const O_NOFOLLOW: u32 = 0o400_000;
    // Part 1: path and open-flag errors with only Fd(3) free under RLIMIT_NOFILE = 4.
    alone("open::tests::a_failed_open_leaves_no_number_behind", || {
        let mut texts = Texts::default();
        let limit = Rlimit {
            soft: Limit(u64::from(FILE) + 1),
            hard: Limit(u64::from(FILE) + 1),
        };
        let limit_at = DATA + texts.0.len() as u32;
        texts.0.extend(bytes_of(&limit));
        let [missing, file_path, file_slash, link, folder] =
            ["/missing", "/numbers", "/numbers/", "/to_folder", "/folder"].map(|p| texts.at(p));
        let set_limit = call(SYS_PRLIMIT64, [0, 7, limit_at, 0]);
        let rows = [
            ("limit to 4", set_limit, Ok(0)),
            ("missing", call(SYS_OPEN, [missing, 0]), Err(Errno::ENOENT)),
            (
                "read-only file",
                call(SYS_OPEN, [file_path, O_WRONLY]),
                Err(Errno::EROFS),
            ),
            (
                "file with slash",
                call(SYS_OPEN, [file_slash, 0]),
                Err(Errno::ENOTDIR),
            ),
            (
                "link with O_NOFOLLOW",
                call(SYS_OPEN, [link, O_NOFOLLOW]),
                Err(Errno::ELOOP),
            ),
            (
                "folder for writing",
                call(SYS_OPEN, [folder, O_WRONLY]),
                Err(Errno::EISDIR),
            ),
            (
                "a failed open leaves its number free",
                call(SYS_OPEN, [file_path, 0]),
                Ok(FILE),
            ),
            ("close it", call(SYS_CLOSE, [FILE]), Ok(0)),
        ];
        let steps = rows.map(|(_, step, _)| step);
        let mut host = boots_short();
        let (_, answers) = runs_in(&mut host, numbers(64), 1, &program(&steps, &texts.0));
        assert_eq!(answers.len(), rows.len());
        for ((what, _, want), answer) in rows.into_iter().zip(answers) {
            assert_eq!(
                answer,
                want.map_or_else(no, i64::from),
                "{what}: a failed open leaves its number free"
            );
        }

        // Part 2: ENOMEM while walking a long symlink after `open_new` has already reserved Fd(3).
        let mut packer = carrick_linux::Packer::new();
        let about = About {
            user: Uid(0),
            group: Gid(0),
            mode: Mode(0o644),
            modified: WallTime(0),
        };
        let path = |p| TreePath::new(p).expect("a path");
        packer
            .file(&path("/numbers"), about, Contents::Here(std::vec![0; 64]))
            .expect("file");
        let long_target = std::format!("{}numbers", "/".repeat(3000));
        packer
            .link(&path("/long_link"), about, long_target.as_bytes())
            .expect("long link");

        let mut texts = Texts::default();
        let limit_at = DATA + texts.0.len() as u32;
        texts.0.extend(bytes_of(&limit));
        let [long_link, file_path] = ["/long_link", "/numbers"].map(|p| texts.at(p));
        let rows2 = [
            (
                "limit to 4",
                call(SYS_PRLIMIT64, [0, 7, limit_at, 0]),
                Ok(0),
            ),
            (
                "open without memory says ENOMEM",
                call(SYS_OPEN, [long_link, 0]),
                Err(Errno::ENOMEM),
            ),
            (
                "open without memory leaves its number free",
                call(SYS_OPEN, [file_path, 0]),
                Ok(FILE),
            ),
        ];
        let steps2 = rows2.map(|(_, step, _)| step);
        // The record of an open file has this size: 512 bytes.
        *SHORT.lock().unwrap() = Some((3, 0));
        let (_, answers2) = runs_in(&mut host, packer, 2, &program(&steps2, &texts.0));
        assert_eq!(answers2.len(), rows2.len());
        for ((what, _, want), answer) in rows2.into_iter().zip(answers2) {
            assert_eq!(answer, want.map_or_else(no, i64::from), "{what}");
        }
        stop(host)
    })
}

/// `O_CLOEXEC` is the descriptor's own, and `F_GETFL` never shows it: open(2), fcntl(2). The program `paths` asks real Linux the same.
#[test]
fn a_descriptor_knows_whether_it_closes() {
    const CLOSES: u32 = 0o2_000_000;
    const PLACE: u32 = 0o10_000_000;
    const LARGEFILE: u32 = 0o100_000;
    const F_GETFD: u32 = 1;
    const F_GETFL: u32 = 3;
    alone("open::tests::a_descriptor_knows_whether_it_closes", || {
        let mut texts = Texts::default();
        let [file, folder] = ["numbers", "folder"].map(|path| texts.at(path));
        let get = |n, what| call(SYS_FCNTL, [FILE + n, what, 0]);
        let all = [
            ("a file", call(SYS_OPEN, [file, 0]), FILE),
            ("it stays", get(0, F_GETFD), 0),
            ("one that closes", call(SYS_OPEN, [file, CLOSES]), FILE + 1),
            ("it closes", get(1, F_GETFD), 1),
            ("nobody sees that here", get(1, F_GETFL), LARGEFILE),
            ("the first still stays", get(0, F_GETFD), 0),
            (
                "a folder's place",
                call(SYS_OPENAT, [HERE, folder, PLACE | CLOSES]),
                FILE + 2,
            ),
            ("it closes too", get(2, F_GETFD), 1),
        ];
        let steps = all.map(|(_, step, _)| step);
        let mut host = boot_on(1);
        let image = numbers(512);
        let (_, answers) = runs_in(&mut host, image, 1, &program(&steps, &texts.0));
        assert_eq!(answers.len(), all.len());
        for ((what, _, want), answer) in all.into_iter().zip(answers) {
            assert_eq!(answer, i64::from(want), "{what}")
        }
        stop(host)
    })
}
/// `O_TRUNC` without memory for one thing or another that the open needs. Whoever hears ENOMEM finds the file as it was.
#[test]
fn a_refused_open_empties_nothing() {
    const O_TRUNC: u32 = 0o1000;
    const FOLDER: u32 = (-100i32).cast_unsigned();
    alone("open::tests::a_refused_open_empties_nothing", || {
        let mut host = boots_short();
        host.let_the_clock_run();
        let mut texts = Texts::default();
        let file = texts.at("file");
        texts.0.resize(texts.0.len().next_multiple_of(8), 0);
        let old = DATA + texts.0.len() as u32;
        texts.0.extend(bytes_of(&[11_i64, 12, 13, 14]));
        let [stat, tells] = says(SYS_STAT, file, STAT);
        let steps = [
            call(SYS_CREAT, [file, 0o644]),
            call(SYS_UTIMENSAT, [FOLDER, file, old, 0]),
            call(SYS_OPEN, [file, O_TRUNC, 0]),
            stat,
            tells,
        ];
        let what = mounted(&[at(c"/folder")], c"/folder", &steps, &texts);
        let (mut refused, mut opened) = (0, 0);
        for (job, pieces) in
            (1..).zip((0..SIZES).flat_map(|size| (0..4).map(move |left| (size, left))))
        {
            *SHORT.lock().unwrap() = Some(pieces);
            let (said, answers) = runs_in(&mut host, image(), job, &what);
            assert_eq!(answers[..2], [i64::from(FILE), 0], "the file is there");
            let [_, written, _] = times_of(&said);
            let was = written == [13, 14];
            if answers[2] == no(Errno::ENOMEM) {
                refused += 1;
                assert!(was, "a refused open changes nothing: {pieces:?}")
            } else {
                opened += 1;
                assert_eq!(answers[2], i64::from(FILE) + 1);
                assert!(!was, "it's emptied: {pieces:?}")
            }
        }
        assert!(refused > 0, "there was memory each time");
        assert!(opened > 0, "there was never enough");
        stop(host)
    })
}

/// A file of the image that is opened for writing or cut by its path gets bytes of its own first. Without a page for them both say ENOSPC, as a write does, and
/// the file is as it was. Once there is one, both go.
#[test]
fn a_file_of_the_image_has_no_room_for_its_copy() {
    const O_RDWR: u32 = 2;
    alone(
        "open::tests::a_file_of_the_image_has_no_room_for_its_copy",
        || {
            let mut texts = Texts::default();
            let file = texts.at("/other/covered");
            let stat = says(SYS_STAT, file, STAT);
            let calls = [
                ("open", call(SYS_OPEN, [file, O_RDWR]), i64::from(FILE)),
                ("truncate", call(SYS_TRUNCATE, [file, 3]), 0),
            ];
            let mut host = boots_short();
            for (job, (what, step, goes)) in (1..).zip(calls) {
                let steps = [&stat[..], &[step], &stat, &[step]].concat();
                let root = with_a_root((RootIs::Writable, &[]), c"/", &steps, &texts);
                // There is enough of everything but pages.
                *SHORT.lock().unwrap() = Some((0, 64));
                let (said, answers) = runs_in(&mut host, image(), job, &root);
                let heard = [answers[2], answers[5]];
                assert_eq!(
                    heard,
                    [no(Errno::ENOSPC), goes],
                    "what a program hears when there is no room for a copy: {what}"
                );
                let (before, after) = said.split_at(STAT);
                assert_eq!(before, after, "nothing has changed: {what}")
            }
            stop(host)
        },
    )
}

/// A pipe with a name, in a tree in memory. Linux says the same: `fifonode`, `fifoepolleof` and `named_pipes` in the ladder have its answers, but not those
/// of a pipe that is full.
#[test]
fn a_pipe_with_a_name_has_the_ends_that_it_was_opened_for() {
    alone(
        "open::tests::a_pipe_with_a_name_has_the_ends_that_it_was_opened_for",
        || {
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let path = texts.at("pipe");
            const TO: u32 = DATA + PAGE as u32;
            let some = texts.at("five!");
            // `struct pollfd`: a descriptor, what counts there, and room for what there is.
            let mut polls = |fd: u32, counts: u16| {
                let at = texts.at("");
                texts.0.extend(bytes_of(&[fd]));
                texts.0.extend(bytes_of(&[counts, 0]));
                call(SYS_POLL, [at + 1, 1, 0])
            };
            let [may_read, may_write] = [1, 4].map(|counts| polls(3, counts));
            // `struct epoll_event`.
            let mut event = |counts: u32| {
                let at = texts.at("");
                texts.0.extend(bytes_of(&[counts, 0, 0]));
                at + 1
            };
            let [to_read, to_write] = [1, 4].map(&mut event);
            let heard = event(0);
            const WRITES: u32 = 1;
            const BOTH: u32 = 2;
            const AT_ONCE: u32 = 0o4000;
            const GETPIPE_SZ: u32 = 1032;
            let open = |flags| call(SYS_OPEN, [path, flags, 0]);
            let read = |file, len| call(SYS_READ, [file, TO, len]);
            let write = |file, len| call(SYS_WRITE, [file, TO, len]);
            let close = |file| call(SYS_CLOSE, [file]);
            let (again, closed) = (no(Errno::EAGAIN), no(Errno::EBADF));
            let (nobody, page) = (no(Errno::ENXIO), PAGE as u32);
            let mut rows: Vec<Row> = std::vec![
                ("a pipe is made", call(SYS_MKNOD, [path, 0o010_644, 0]), 0),
                ("to write, and nobody reads", open(WRITES | AT_ONCE), nobody),
                ("access 3", open(3 | AT_ONCE), no(Errno::EINVAL)),
                ("O_DIRECT", open(BOTH | 0o40000), no(Errno::EINVAL)),
                ("both ends", open(BOTH), 3),
                ("an empty one: to read", may_read, 0),
                ("an empty one: to write", may_write, 1),
                ("five bytes", call(SYS_WRITE, [3, some, 5]), 5),
                ("with bytes: to read", may_read, 1),
                ("with bytes: to write", may_write, 1),
                (
                    "it has places?",
                    call(SYS_LSEEK, [3, 0, 0]),
                    no(Errno::ESPIPE)
                ),
                ("its size", call(SYS_FCNTL, [3, GETPIPE_SZ]), 65536),
                ("a reader finds a writer", open(0), 4),
                ("a reader writes", write(4, 1), closed),
                ("a reader reads", read(4, 9), 5),
                ("both ends go", close(3), 0),
                ("then it's the end", read(4, 9), 0),
                ("a writer finds a reader", open(WRITES), 3),
                ("a writer reads", read(3, 9), closed),
                ("and writes", write(3, 9), 9),
                ("the reader goes", close(4), 0),
                ("the writer goes", close(3), 0),
                ("nobody reads again", open(WRITES | AT_ONCE), nobody),
                ("a new reader", open(AT_ONCE), 3),
                ("nothing is left", read(3, 9), 0),
                ("it goes", close(3), 0),
                ("a set", call(SYS_EPOLL_CREATE, [1]), 3),
                ("both ends again", open(BOTH | AT_ONCE), 4),
            ];
            let waits = || call(SYS_EPOLL_WAIT, [3, heard, 1, 0]);
            let adds = |event| call(SYS_EPOLL_CTL, [3, 1, 4, event]);
            let goes = call(SYS_EPOLL_CTL, [3, 2, 4, 0]);
            rows.extend([
                ("the set hears of bytes", adds(to_read), 0),
                ("there are none", waits(), 0),
                ("now there are", write(4, 1), 1),
                ("and it hears", waits(), 1),
                ("they go", read(4, 1), 1),
                ("and it doesn't any more", waits(), 0),
                ("nothing is there", read(4, 1), again),
                ("no more of bytes", goes, 0),
                ("the set hears of room", adds(to_write), 0),
                ("there is some", waits(), 1),
            ]);
            rows.extend((0..16).map(|_| ("it gets full", write(4, page), PAGE as i64)));
            rows.extend([
                ("full", write(4, 1), again),
                ("no room", waits(), 0),
                ("a page goes", read(4, page), PAGE as i64),
                ("room again", waits(), 1),
            ]);
            each_says(&mut host, (image(), 1), &rows, &texts);
            stop(host)
        },
    )
}
/// Whoever waits for the other end of a pipe already knows of an `open` that finds no memory for its file. So that has to close what it has.
#[test]
fn an_open_without_memory_leaves_no_end() {
    static FIFOS: LazyLock<Fifos<Fake>> = LazyLock::new(Fifos::default);
    static PIPES: LazyLock<Pipes<Fake>> = LazyLock::new(Pipes::default);
    static FILES: Pool<OpenFile<Fake>> = Pool::new::<Fake>();
    let tree = Tree::from([(String::new(), Is::Folder)]);
    in_the_kernel("open::tests::an_open_without_memory_leaves_no_end", |by| {
        let place = root_of(&tree, |_| 0o700).root();
        let tally = Tally::new(by.at).expect("there is memory");
        let fifo = Fifo::new(by.at, &FIFOS).expect("there is memory");
        let new = PIPES.with_a_name(&tally);
        let opened = Fifo::opens(&fifo, by.at, by.me, OpensTo::ReadAndWrite, &new, None);
        let named = Named::new(place.clone(), opened.expect("it never waits"), place.node());
        let file = OpenFile::new(What::Named(named), Access::Both);
        let (refused, _) = Refuse::From(0).during(|| {
            // What the heap still has goes to others first.
            let others = iter::from_fn(|| {
                let other = OpenFile::new(What::Place(place.clone()), Access::Neither);
                other.has_a_place(by.at, &FILES).ok()
            });
            let others: Vec<_> = others.collect();
            (file.has_a_place(by.at, &FILES), others).0
        });
        assert!(refused.is_err(), "there is no memory");
        assert!(
            fifo.is_unused(by.at),
            "nobody has it open, and its pipe is still there"
        );
        let writer = Fifo::opens(&fifo, by.at, by.me, OpensTo::Write, &new, None);
        assert!(matches!(writer, Err(OpenEnd::NobodyReads)), "nobody reads")
    })
}

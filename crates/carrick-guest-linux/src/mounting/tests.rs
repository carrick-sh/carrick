//! What a program finds where its launch has mounted something. The record `mount_edges` has what Linux says of a tree that Docker has mounted.
extern crate std;

use crate::{
    attributes::tests::tree,
    calls::{DATA, PAGE, Texts, boot_on, call, file_with, forks, maps, no, runs_in},
    load::tests::refused,
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::Step,
    hosted::{File, LinuxLaunch, launch_linux_in, linux_first, stop},
};
use carrick_linux::{About, Contents, Packer, TreePath};
use carrick_linux_abi::{
    Errno, Features, First, Gid, Mode, MountAt, MountList, Programs, RootIs, StatX86, Statfs,
    TreeLimit, Uid, x86_64::*,
};
use carrick_wire::{Cursor, StartError, WallTime};
use core::{ffi::CStr, num::NonZeroU64};
use std::{string::String, vec, vec::Vec};

/// Where a call puts its answer.
const TO: u32 = DATA + PAGE as u32;
const MIB: u64 = 1 << 20;
/// statfs(2): `TMPFS_MAGIC`, and the flags of a mount.
pub(crate) const TMPFS: u64 = 0x0102_1994;
pub(crate) const NOSUID: u64 = 2;
pub(crate) const NODEV: u64 = 4;
pub(crate) const NOEXEC: u64 = 8;
pub(crate) const VALID: u64 = 0x20;
pub(crate) const RELATIME: u64 = 0x1000;

/// access(2): `W_OK`.
const TO_WRITE: u32 = 2;
/// open(2): `O_CREAT` and `O_RDWR`.
const TO_MAKE: u32 = 0o102;

pub(crate) fn at(path: &CStr) -> MountAt<'_> {
    MountAt {
        path,
        limit: NonZeroU64::new(MIB).map(TreeLimit),
        programs: Programs::NeverRun,
    }
}
/// A program with these mounts, which begins in this folder.
pub(crate) fn mounted(
    mounts: &[MountAt<'_>],
    folder: &CStr,
    steps: &[Step],
    texts: &Texts,
) -> LinuxLaunch {
    with_a_root((RootIs::ReadOnly, mounts), folder, steps, texts)
}
/// The same, and programs may write to its root, or not.
pub(crate) fn with_a_root(
    (root, mounts): (RootIs, &[MountAt<'_>]),
    folder: &CStr,
    steps: &[Step],
    texts: &Texts,
) -> LinuxLaunch {
    let mut bytes = vec![0; MountList::len(mounts).expect("a few")];
    let first = First {
        path: c"/tmp/it",
        folder,
        features: Features::default(),
        root,
        mounts: MountList::write(mounts, &mut bytes).expect("there is room"),
    };
    let program = file_with(steps, &texts.0, texts.0.len().max(2 * PAGE));
    linux_first(&first, &[c"it"], &[], &[File::unnamed(&program)])
}
/// [`tree`], and links to folders and a folder with names in it.
pub(crate) fn image() -> Packer<'static> {
    let mut packer = tree();
    let about = About {
        user: Uid(7),
        group: Gid(8),
        mode: Mode(0o755),
        modified: WallTime(0),
    };
    let path = |path| TreePath::new(path).expect("a path");
    let all = [
        packer.link(&path("/to_folder"), about, b"folder"),
        packer.link(&path("/to_root"), about, b"/"),
        packer.folder(&path("/other"), about),
        packer.file(
            &path("/other/covered"),
            about,
            Contents::Here(vec![b'x'; 9]),
        ),
    ];
    assert!(all.iter().all(Result::is_ok), "{all:?}");
    packer
}
/// Says all that came of these calls: what each has put at [`TO`], which is so many bytes.
pub(crate) fn says(n: u32, path: u32, len: usize) -> [Step; 2] {
    [call(n, [path, TO]), call(SYS_WRITE, [1, TO, len as u32])]
}
pub(crate) const STAT: usize = size_of::<StatX86>();
pub(crate) const STATFS: usize = size_of::<Statfs>();
pub(crate) type Words = [u64; STATFS / 8];
/// What `stat` says: the device, the rights with the kind, and whose it is.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Its {
    pub(crate) device: u64,
    pub(crate) mode: u64,
    pub(crate) user: u64,
    pub(crate) group: u64,
}
pub(crate) fn its(bytes: &[u8]) -> Its {
    let words: [u64; STAT / 8] = Cursor::new(bytes).take().expect("all of it");
    let low = |word: u64| word & 0xffff_ffff;
    Its {
        device: words[0],
        mode: low(words[3]),
        user: words[3] >> 32,
        group: low(words[4]),
    }
}
/// The names in this folder. It's the first file that the program opens.
pub(crate) fn lists(path: u32) -> [Step; 4] {
    const FOLDER: u32 = 3;
    const LEN: u32 = PAGE as u32 / 2;
    /// Nobody else writes here, so behind a list are zeros. A program lists one folder at most.
    const LIST: u32 = TO + LEN;
    [
        call(SYS_OPEN, [path, 0]),
        call(SYS_GETDENTS64, [FOLDER, LIST, LEN]),
        call(SYS_WRITE, [1, LIST, LEN]),
        call(SYS_CLOSE, [FOLDER]),
    ]
}
pub(crate) fn names(mut list: &[u8]) -> Vec<String> {
    /// `d_reclen` and `d_name` in getdents(2).
    const LEN: usize = 16;
    const NAME: usize = 19;
    let mut all = Vec::new();
    loop {
        let len: u16 = Cursor::new(&list[LEN..]).take().expect("its length");
        // Behind the last one is nothing.
        if len == 0 {
            break;
        }
        let (one, rest) = list.split_at(len.into());
        let name = one[NAME..].split(|byte| *byte == 0).next();
        all.push(String::from_utf8(name.expect("a name").to_vec()).expect("our own"));
        list = rest
    }
    all.sort();
    all
}

/// It has the rights of the folder that it covers, and belongs to root *(Docker 26, Linux 6.12)*. It's a device of its own, and `statfs` says what it is,
/// how much fits, and that no program runs from there. What it covers isn't there any more.
#[test]
fn a_mount_covers_a_folder() {
    alone("mounting::tests::a_mount_covers_a_folder", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [root, one, other, covered, etc, new] = [
            "/",
            "/folder",
            "/other",
            "/other/covered",
            "/etc",
            "/folder/new",
        ]
        .map(|path| texts.at(path));
        let steps = [
            &says(SYS_STAT, root, STAT)[..],
            &says(SYS_STAT, one, STAT),
            &says(SYS_STAT, other, STAT),
            &says(SYS_STATFS, one, STATFS),
            &says(SYS_STATFS, other, STATFS),
            &lists(other),
            &says(SYS_STATFS, etc, STATFS),
            &[call(SYS_STAT, [covered, TO])],
            &[call(SYS_OPEN, [new, TO_MAKE, 0o644])],
            &[root, one].map(|path| call(SYS_ACCESS, [path, TO_WRITE])),
        ]
        .concat();
        let mounts = [
            at(c"/folder"),
            MountAt {
                limit: None,
                programs: Programs::MayRun,
                ..at(c"/other")
            },
            MountAt {
                limit: NonZeroU64::new(1 << 40).map(TreeLimit),
                ..at(c"/etc")
            },
        ];
        let what = mounted(&mounts, c"/", &steps, &texts);
        let (said, answers) = runs_in(&mut host, image(), 1, &what);
        let (stats, said) = said.split_at(3 * STAT);
        let [root, one, other] = [0, 1, 2].map(|n| its(&stats[n * STAT..][..STAT]));
        let want = |device, mode| Its {
            device,
            mode,
            user: 0,
            group: 0,
        };
        assert_eq!(one, want(one.device, 0o041_700), "a mount on /folder");
        assert_eq!(other, want(other.device, 0o040_755), "a mount on /other");
        let devices = [root.device, one.device, other.device];
        assert!(
            devices[0] != devices[1] && devices[0] != devices[2] && devices[1] != devices[2],
            "each is a device of its own: {devices:x?}"
        );
        let (both, list) = said.split_at(2 * STATFS);
        let mut both = Cursor::new(both);
        let [small, large]: [Words; 2] = [(); 2].map(|()| both.take().expect("all of it"));
        let usual = NOSUID | NODEV | VALID | RELATIME;
        assert_eq!(small[0], TMPFS, "what kind it is");
        assert_eq!(small[1..5], [4096, 256, 256, 256], "1 MiB, and all is free");
        assert_eq!(small[10], usual | NOEXEC, "the flags of a mount");
        assert_eq!(
            large[10], usual,
            "the flags of a mount that may run programs"
        );
        assert!(
            large[2] == large[3] && large[2] > 256,
            "without a limit it is as large as there is memory: {large:?}"
        );
        assert_eq!([small[7], large[7]], devices[1..], "the same device");
        let (list, huge) = list.split_at(list.len() - STATFS);
        assert_eq!(names(list), [".", ".."], "a mount is empty");
        let huge: Words = Cursor::new(huge).take().expect("all of it");
        assert!(
            huge[2] == huge[3] && (256..=large[2]).contains(&huge[2]),
            "a limit behind all memory is as large as there is memory: {huge:?}"
        );
        let [.., covered, new, root, one] = answers[..] else {
            panic!("no answers: {answers:?}")
        };
        assert_eq!(covered, -2, "what is covered");
        assert_eq!([root, one], [-30, 0], "who may write there");
        assert_eq!(new, 3, "a new file in a mount");
        stop(host)
    })
}
/// A later mount finds an earlier one, and a folder that isn't there is made in it: root's, with the usual rights. So is each on the way.
/// A link leads where it leads, and `..` goes out of a mount.
#[test]
fn a_mount_goes_into_another_one() {
    alone("mounting::tests::a_mount_goes_into_another_one", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [folder, a, b, up] =
            ["/folder", "/folder/a", "/folder/a/b", "../../.."].map(|path| texts.at(path));
        let cwd = [call(SYS_GETCWD, [TO, 64]), call(SYS_WRITE, [1, TO, 64])];
        let steps = [
            &says(SYS_STAT, folder, STAT)[..],
            &says(SYS_STAT, a, STAT),
            &says(SYS_STAT, b, STAT),
            &cwd,
            &[call(SYS_CHDIR, [up])],
            &cwd,
            &lists(folder),
        ]
        .concat();
        let mounts = [at(c"/to_folder"), at(c"/to_folder/a/b")];
        let what = mounted(&mounts, c"/folder/a/b", &steps, &texts);
        let (said, _) = runs_in(&mut host, image(), 1, &what);
        let (stats, said) = said.split_at(3 * STAT);
        let [folder, a, b] = [0, 1, 2].map(|n| its(&stats[n * STAT..][..STAT]));
        assert_eq!(folder.mode, 0o041_700, "the mount that a link leads to");
        let made = Its {
            device: folder.device,
            mode: 0o040_755,
            user: 0,
            group: 0,
        };
        assert_eq!(a, made, "the folder on the way");
        assert_eq!(b.mode, 0o040_755, "the folder that was made for a mount");
        assert_ne!(b.device, a.device, "the mount in it");
        let (begins, said) = said.split_at(64);
        assert!(begins.starts_with(b"/folder/a/b\0"), "where it begins");
        let (goes, list) = said.split_at(64);
        assert!(goes.starts_with(b"/\0"), "three folders up");
        assert_eq!(names(list), [".", "..", "a"], "what is in the first mount");
        stop(host)
    })
}
/// Each of these is refused as a mount, and never as a program that isn't there. Nothing of the container is left, and the next one runs.
#[test]
fn a_mount_needs_a_folder() {
    alone("mounting::tests::a_mount_needs_a_folder", || {
        let mut host = boot_on(1);
        let none = Texts::default();
        let cases: [&[MountAt<'_>]; 9] = [
            &[at(c"/nowhere")],
            &[at(c"/folder/c/d")],
            &[at(c"/file")],
            &[at(c"/file/x")],
            &[at(c"/to_nothing")],
            &[at(c"/to_root")],
            &[at(c"folder")],
            &[at(c"/proc/nothing")],
            // The first one is there already, and nobody sees it.
            &[at(c"/folder"), at(c"/nowhere")],
        ];
        for (mounts, job) in cases.into_iter().zip(1..) {
            let what = mounted(mounts, c"/", &[], &none);
            let why = refused(&mut host, job, |host| {
                launch_linux_in(host, image(), job, [0; 3], &what)
            });
            let last = mounts.last().expect("one at least").path;
            assert_eq!(why, StartError::BadMount, "a mount on {last:?}");
        }
        let what = mounted(&[at(c"/folder")], c"/", &[], &none);
        runs_in(&mut host, image(), 100, &what);
        stop(host)
    })
}
/// The child sees the very trees of its parent, and another container has its own.
#[test]
fn a_child_has_the_same_mounts() {
    alone("mounting::tests::a_child_has_the_same_mounts", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let folder = texts.at("/folder");
        let stat = says(SYS_STAT, folder, STAT);
        let waits = call(SYS_WAIT4, [u32::MAX, 0, 0, 0]);
        let steps = forks(&stat, &[&[waits][..], &stat].concat());
        let what = mounted(&[at(c"/folder")], c"/", &steps, &texts);
        let [first, second] = [1, 2].map(|job| {
            let (said, _) = runs_in(&mut host, image(), job, &what);
            assert_eq!(said.len(), 2 * STAT, "both say something");
            let (child, parent) = said.split_at(STAT);
            assert_eq!(its(child), its(parent), "what a child sees");
            its(child).device
        });
        assert_ne!(first, second, "each container has a tree of its own");
        stop(host)
    })
}

/// `/folder` is a mount from which no program may run, and from `/other` they may. An empty file that may run is no program (ENOEXEC) *(record:
/// `never_runs`)*.
#[test]
fn a_mount_says_whether_programs_run() {
    /// open(2): `O_CREAT` with `O_RDWR`, and the first descriptor that it gives.
    const MAKES: u32 = TO_MAKE;
    const FILE: u32 = 3;
    /// Nothing else of the program is here.
    const THERE: u32 = 0x70_0000;
    const READS: u32 = 1;
    const RUNS: u32 = 4;
    const SHARED: u32 = 0x11;
    const PRIVATE: u32 = 0x12;
    const TO_RUN: u32 = 1;
    alone("mounting::tests::a_mount_says_whether_programs_run", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let places = [
            (["/folder", "/folder/new"], [Errno::EACCES, Errno::EPERM]),
            (["/other", "/other/new"], [Errno::ENOEXEC; 2]),
        ];
        let places = places.map(|(paths, wants)| (paths.map(|path| texts.at(path)), wants));
        let rows = places.iter().flat_map(|([folder, file], [runs, refuses])| {
            let may = *runs == Errno::ENOEXEC;
            let or = |yes: i64, why: &Errno| if may { yes } else { no(*why) };
            let maps_as = |rights, kind| maps(THERE, PAGE as u32, rights, kind, FILE, 0);
            let there = i64::from(THERE);
            let gets = call(SYS_MPROTECT, [THERE, PAGE as u32, READS | RUNS]);
            [
                ("make", call(SYS_OPEN, [*file, MAKES, 0o755]), FILE.into()),
                // A file that is open to write can't be mapped as shared yet.
                ("close it", call(SYS_CLOSE, [FILE]), 0),
                ("open to read", call(SYS_OPEN, [*file, 0]), FILE.into()),
                ("execve", call(SYS_EXECVE, [*file, 0, 0]), no(*runs)),
                (
                    "open to write",
                    call(SYS_OPEN, [*file, 2]),
                    i64::from(FILE) + 1,
                ),
                (
                    "execve of a file that is open to write",
                    call(SYS_EXECVE, [*file, 0, 0]),
                    no(if may { Errno::ETXTBSY } else { Errno::EACCES }),
                ),
                ("nobody writes", call(SYS_CLOSE, [FILE + 1]), 0),
                (
                    "access to a file",
                    call(SYS_ACCESS, [*file, TO_RUN]),
                    or(0, &Errno::EACCES),
                ),
                ("access to a folder", call(SYS_ACCESS, [*folder, TO_RUN]), 0),
                (
                    "mmap to run",
                    maps_as(READS | RUNS, PRIVATE),
                    or(there, refuses),
                ),
                ("mmap to read", maps_as(READS, PRIVATE), there),
                ("mprotect to run", gets, or(0, &Errno::EACCES)),
                ("mmap to read, shared", maps_as(READS, SHARED), there),
                ("mprotect to run, shared", gets, or(0, &Errno::EACCES)),
                ("close", call(SYS_CLOSE, [FILE]), 0),
            ]
            .map(|row| (may, row))
        });
        let rows: Vec<_> = rows.collect();
        let steps: Vec<_> = rows.iter().map(|(_, (_, step, _))| *step).collect();
        let may_run = MountAt {
            programs: Programs::MayRun,
            ..at(c"/other")
        };
        let what = mounted(&[at(c"/folder"), may_run], c"/", &steps, &texts);
        let (_, answers) = runs_in(&mut host, image(), 1, &what);
        for ((may, (what, _, wants)), is) in rows.iter().zip(answers) {
            assert_eq!(is, *wants, "{what}, and programs may run there: {may}")
        }
        stop(host)
    })
}

mod root;

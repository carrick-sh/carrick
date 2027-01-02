//! A container's root over its image: what programs can change there, and who sees it. What Linux says of each call is in the records of the ladder's programs.
//! Here it's two containers and one image, and what a launch makes.
extern crate std;

use super::{STAT, STATFS, TO, TO_WRITE, Words, at, image, its, lists, names, says, with_a_root};
use crate::{
    calls::{Texts, boot_on, call, runs_in},
    load::tests::refused,
};
use carrick_ladder::{
    alone::alone,
    hosted::{launch_linux_in, stop},
};
use carrick_linux_abi::{RootIs, x86_64::*};
use carrick_wire::{Cursor, StartError};
use std::vec::Vec;

/// open(2).
const O_RDWR: u32 = 2;
const O_CREAT: u32 = 0o100;
const O_TMPFILE: u32 = 0o20_200_000;
const PIPE: u32 = 0o010_000;
const EROFS: i64 = -30;
const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const ENOSYS: i64 = -38;
/// statfs(2): nobody can write there. The other two are that the flags are there, and that no reading changes a time.
const READ_ONLY: u64 = 1;
const USUAL: u64 = 0x420;

/// Programs make, change and remove what is in their root, also what came with the image. Another container of the same image sees nothing of it, and where the
/// root can only be read each of these is EROFS.
#[test]
fn programs_change_their_root() {
    alone("mounting::tests::root::programs_change_their_root", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [
            root,
            file,
            new,
            new_file,
            other,
            covered,
            pipe,
            to_file,
            second,
        ] = [
            "/",
            "/file",
            "/new",
            "/new/file",
            "/other",
            "/other/covered",
            "/pipe",
            "/to_file",
            "/second",
        ]
        .map(|path| texts.at(path));
        let steps = [
            call(SYS_ACCESS, [root, TO_WRITE]),
            call(SYS_MKDIR, [new, 0o755]),
            call(SYS_OPEN, [new_file, O_CREAT | O_RDWR, 0o644]),
            call(SYS_MKNOD, [pipe, PIPE | 0o600, 0]),
            call(SYS_CHMOD, [file, 0o600]),
            call(SYS_OPEN, [file, O_RDWR]),
            call(SYS_UNLINK, [covered]),
            call(SYS_RMDIR, [other]),
            call(SYS_STAT, [other, TO]),
            // Nobody has written yet how a program makes a file without a name.
            call(SYS_OPEN, [root, O_TMPFILE | O_RDWR, 0o600]),
            call(SYS_SYMLINK, [file, to_file]),
            // A layer has no second names yet. Linux says the same of a file system without them.
            call(SYS_LINK, [file, second]),
            // A list opens its folder as the first number.
            call(SYS_CLOSE, [3]),
            call(SYS_CLOSE, [4]),
        ];
        let steps = [
            &steps[..],
            &says(SYS_STAT, file, STAT),
            &says(SYS_STATFS, root, STATFS),
            &lists(root),
        ]
        .concat();
        let of_image = [
            ".",
            "..",
            "console",
            "dev",
            "etc",
            "fifo",
            "file",
            "folder",
            "link",
            "null",
            "private",
            "proc",
            "program",
            "same",
            "sys",
            "tmp",
            "to_folder",
            "to_nothing",
            "to_root",
        ];
        for (job, is) in (1..).zip([RootIs::Writable, RootIs::ReadOnly, RootIs::Writable]) {
            let what = with_a_root((is, &[]), c"/", &steps, &texts);
            let (said, answers) = runs_in(&mut host, image(), job, &what);
            let (stat, rest) = said.split_at(STAT);
            let (size, list) = rest.split_at(STATFS);
            let size: Words = Cursor::new(size).take().expect("all of it");
            let now = names(list);
            if is == RootIs::ReadOnly {
                let mut want = [EROFS; 8];
                // Its folder isn't there, and that comes first.
                want[2] = ENOENT;
                assert_eq!(answers[..8], want, "a root that stays as it is");
                assert_eq!(its(stat).mode, 0o104_644, "the image's file");
                assert_eq!((size[3], size[10]), (0, USUAL | READ_ONLY));
                let mut all: Vec<_> = of_image.into();
                all.push("other");
                all.sort();
                assert_eq!(now, all);
                continue;
            }
            let want = [0, 0, 3, 0, 0, 4, 0, 0, ENOENT, ENOSYS, 0, EPERM];
            assert_eq!(answers[..12], want, "what programs may do in their root");
            assert_eq!(its(stat).mode, 0o100_600, "the container's file");
            assert_eq!(size[10], USUAL, "the flags of a root");
            assert!(size[3] > 0, "there is room in it");
            let mut all: Vec<_> = of_image.into();
            all.extend(["new", "pipe", "to_file"]);
            all.sort();
            assert_eq!(now, all, "what is in the root now")
        }
        stop(host)
    })
}
/// What a program sees of a file of its image that it opens, as `copyup` has it from Linux: only an open for writing changes it, and only the time of its last
/// change. Whoever has it open has all of it, also once its name has gone.
#[test]
fn an_open_for_writing_changes_a_file() {
    alone(
        "mounting::tests::root::an_open_for_writing_changes_a_file",
        || {
            /// How many bytes [`image`] has in `/other/covered`.
            const LONG: usize = 9;
            // Which of the words of `struct stat` it is. Of a time it's the seconds.
            const SIZE: usize = 6;
            const WRITTEN: usize = 11;
            const CHANGED: usize = 13;
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let [file, covered] = ["/file", "/other/covered"].map(|path| texts.at(path));
            let stats = [file, covered].map(|path| says(SYS_STAT, path, STAT));
            let steps = [
                &stats[0][..],
                &[call(SYS_OPEN, [file, 0])],
                &stats[0],
                &[call(SYS_OPEN, [file, O_RDWR])],
                &stats[0],
                &stats[1],
                &[call(SYS_OPEN, [covered, O_CREAT | O_RDWR, 0o644])],
                &stats[1],
                &[call(SYS_UNLINK, [covered])],
                &says(SYS_FSTAT, 5, STAT),
                &[
                    call(SYS_READ, [5, TO, LONG as u32]),
                    call(SYS_WRITE, [1, TO, LONG as u32]),
                ],
            ]
            .concat();
            let what = with_a_root((RootIs::Writable, &[]), c"/", &steps, &texts);
            let (said, _) = runs_in(&mut host, image(), 1, &what);
            let (stats, bytes) = said.split_at(6 * STAT);
            let stats = stats
                .chunks(STAT)
                .map(|one| -> [u64; STAT / 8] { Cursor::new(one).take().expect("all of it") });
            let stats: Vec<_> = stats.collect();
            // What an open for reading leaves of `/file`, then one for writing, and one with `O_CREAT` of the other file.
            let pairs = [[0, 1], [1, 2], [3, 4]];
            let stays = |word: usize| pairs.map(|[a, b]| stats[a][word] == stats[b][word]);
            assert_eq!(stays(CHANGED), [true, false, false], "when it has changed");
            assert_eq!(stays(WRITTEN), [true; 3], "when it was written");
            assert_eq!(stays(SIZE), [true; 3], "how long it is");
            // The number of its names is the third word.
            assert_eq!(
                (stats[5][2], stats[5][SIZE]),
                (0, LONG as u64),
                "without a name"
            );
            assert_eq!(bytes, [b'x'; LONG], "what it has in it");
            stop(host)
        },
    )
}
/// A folder that a mount needs is made, and so is the one where the program begins, each with all that is missing above it. They are root's. If a file is in the
/// way, or the root can only be read, nobody makes one.
#[test]
fn a_launch_makes_its_folders() {
    alone("mounting::tests::root::a_launch_makes_its_folders", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [work, begins] = ["/work", "."].map(|path| texts.at(path));
        let steps = [
            &says(SYS_STAT, work, STAT)[..],
            &says(SYS_STAT, begins, STAT),
            &[call(SYS_GETCWD, [TO, 64]), call(SYS_WRITE, [1, TO, 64])],
        ]
        .concat();
        let mounts = [at(c"/work/tree")];
        let what = with_a_root((RootIs::Writable, &mounts), c"/srv/app", &steps, &texts);
        let (said, _) = runs_in(&mut host, image(), 1, &what);
        let (stats, cwd) = said.split_at(2 * STAT);
        let [work, begins] = [0, 1].map(|n| its(&stats[n * STAT..][..STAT]));
        assert_eq!((work.mode, work.user), (0o040_755, 0), "above a mount");
        assert_eq!(begins, work, "where it begins");
        assert!(cwd.starts_with(b"/srv/app\0"), "where it begins");
        let refuses = [
            (RootIs::Writable, c"/file/x"),
            (RootIs::Writable, c"/file"),
            (RootIs::ReadOnly, c"/srv/app"),
        ];
        for (job, (root, folder)) in (2..).zip(refuses) {
            let what = with_a_root((root, &[]), folder, &[], &texts);
            let why = refused(&mut host, job, |host| {
                launch_linux_in(host, image(), job, [0; 3], &what)
            });
            assert_eq!(why, StartError::NotFound, "{root:?}, {folder:?}")
        }
        stop(host)
    })
}

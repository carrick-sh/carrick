//! A container's root over its image: what programs can change there, and who sees it. What Linux says of each call is in the records of the ladder's programs.
//! Here it's two containers and one image, and what a launch makes.
extern crate std;

use super::{STAT, STATFS, TO, TO_WRITE, Words, at, image, its, lists, names, says, with_a_root};
use crate::{
    calls::{DATA, Texts, boot_on, call, runs_in},
    load::tests::refused,
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::Step,
    hosted::{launch_linux_in, stop},
};
use carrick_linux_abi::{Limit, Rlimit, RootIs, x86_64::*};
use carrick_wire::{Cursor, StartError, bytes_of};
use std::vec::Vec;

/// open(2).
const O_RDWR: u32 = 2;
const O_CREAT: u32 = 0o100;
const O_TMPFILE: u32 = 0o20_200_000;
const O_EXCL: u32 = 0o200;
const PIPE: u32 = 0o010_000;
const EROFS: i64 = -30;
const ENOENT: i64 = -2;
const EPERM: i64 = -1;
const EXDEV: i64 = -18;
/// The current folder, for a path that begins there.
const HERE: u32 = -100_i32 as u32;
/// linkat(2) with `AT_EMPTY_PATH`: the file is the one that is open.
const WHAT_IS_OPEN: u32 = 0x1000;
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
            call(SYS_SYMLINK, [file, to_file]),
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
            let want = [0, 0, 3, 0, 0, 4, 0, 0, ENOENT, 0, 0];
            assert_eq!(answers[..11], want, "what programs may do in their root");
            assert_eq!(its(stat).mode, 0o100_600, "the container's file");
            assert_eq!(size[10], USUAL, "the flags of a root");
            assert!(size[3] > 0, "there is room in it");
            let mut all: Vec<_> = of_image.into();
            all.extend(["new", "pipe", "second", "to_file"]);
            all.sort();
            assert_eq!(now, all, "what is in the root now")
        }
        stop(host)
    })
}
/// Whoever has a file of their root open gives it another name by its number, but only as long as it has one. A folder gets none, and a file from elsewhere neither.
#[test]
fn an_open_file_gets_a_name() {
    alone("mounting::tests::root::an_open_file_gets_a_name", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [root, file, second, third, nothing] =
            ["/", "/other/covered", "/second", "/third", ""].map(|path| texts.at(path));
        let links = |fd: u32, to: u32| call(SYS_LINKAT, [fd, nothing, HERE, to, WHAT_IS_OPEN]);
        let steps = [
            call(SYS_OPEN, [file, O_RDWR]),
            links(3, second),
            call(SYS_UNLINK, [file]),
            links(3, file),
            call(SYS_UNLINK, [file]),
            call(SYS_UNLINK, [second]),
            links(3, third),
            call(SYS_OPEN, [root, 0]),
            links(4, third),
            call(SYS_MEMFD_CREATE, [file, 0]),
            links(5, third),
            // Without a name from the start. Whoever says O_EXCL never wants one.
            call(SYS_OPEN, [root, O_TMPFILE | O_RDWR, 0o600]),
            call(SYS_OPEN, [root, O_TMPFILE | O_RDWR | O_EXCL, 0o600]),
            links(6, third),
            links(7, file),
            call(SYS_UNLINK, [third]),
            links(6, third),
        ];
        let what = with_a_root((RootIs::Writable, &[]), c"/", &steps, &texts);
        let (_, answers) = runs_in(&mut host, image(), 1, &what);
        let want = [
            3, 0, 0, 0, 0, 0, ENOENT, 4, EPERM, 5, EXDEV, 6, 7, 0, ENOENT, 0, ENOENT,
        ];
        assert_eq!(answers[..17], want, "names for what is open");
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
/// Who gets a file of the image with bytes of its own, and what is in it then: the table of `SLICE6.md`, 6.6. Each of them wants to write two bytes after that.
/// Whoever hasn't asked for it can't, and the file is as the image has it. What Linux says of them is in the records of `copyup`.
#[test]
fn what_gets_bytes_of_its_own() {
    alone("mounting::tests::root::what_gets_bytes_of_its_own", || {
        /// open(2).
        const O_WRONLY: u32 = 1;
        const O_TRUNC: u32 = 0o1000;
        const O_DIRECTORY: u32 = 0o200_000;
        const O_PATH: u32 = 0o10_000_000;
        const EBADF: i64 = -9;
        const ETXTBSY: i64 = -26;
        const EMFILE: i64 = -24;
        const READ: u32 = 16;
        // Which of the words of `struct stat` it is. Of a time it's the seconds.
        const CHANGED: usize = 13;
        let mut texts = Texts::default();
        let [file, itself, two] = ["/other/covered", "/tmp/it", "ab"].map(|text| texts.at(text));
        texts.0.resize(texts.0.len().next_multiple_of(8), 0);
        let [few, many] = [3, 1024].map(|soft| {
            let at = DATA + texts.0.len() as u32;
            let (soft, hard) = (Limit(soft), Limit(1024));
            texts.0.extend(bytes_of(&Rlimit { soft, hard }));
            at
        });
        let open = |flags| call(SYS_OPEN, [file, flags, 0o644]);
        let cut = |path, len| call(SYS_TRUNCATE, [path, len]);
        // What it does, what it hears, what a write to the file hears then, and what is in the file if it has changed.
        let rows: [(&str, Step, i64, i64, Option<&str>); 17] = [
            ("to write", open(O_WRONLY), 3, 2, Some("abxxxxxxx")),
            ("for both", open(O_RDWR), 3, 2, Some("abxxxxxxx")),
            ("O_CREAT", open(O_RDWR | O_CREAT), 3, 2, Some("abxxxxxxx")),
            ("O_TRUNC", open(O_RDWR | O_TRUNC), 3, 2, Some("ab")),
            ("O_TRUNC to read", open(O_TRUNC), 3, EBADF, Some("")),
            ("truncate", cut(file, 4), 0, EBADF, Some("xxxx")),
            (
                "truncate to more",
                cut(file, 11),
                0,
                EBADF,
                Some("xxxxxxxxx\0\0"),
            ),
            ("to read", open(0), 3, EBADF, None),
            ("O_CREAT to read", open(O_CREAT), 3, EBADF, None),
            ("O_PATH", open(O_PATH), 3, EBADF, None),
            ("access mode 3", open(3), 3, EBADF, None),
            ("access", call(SYS_ACCESS, [file, TO_WRITE]), 0, EBADF, None),
            ("O_EXCL", open(O_RDWR | O_CREAT | O_EXCL), -17, EBADF, None),
            ("a folder", open(O_RDWR | O_DIRECTORY), -20, EBADF, None),
            ("no number is free", open(O_RDWR), EMFILE, EBADF, None),
            (
                "what runs",
                call(SYS_OPEN, [itself, O_RDWR]),
                ETXTBSY,
                EBADF,
                None,
            ),
            (
                "truncate of what runs",
                cut(itself, 4),
                ETXTBSY,
                EBADF,
                None,
            ),
        ];
        let mut host = boot_on(1);
        for (job, (what, does, hears, writes, new)) in (1..).zip(rows) {
            let about = if hears == ETXTBSY { itself } else { file };
            let limits = |at| call(SYS_PRLIMIT64, [0, 7, at, 0]);
            let most = if hears == EMFILE { few } else { many };
            let stat = says(SYS_STAT, about, STAT);
            let steps = [
                &stat[..],
                &[limits(most), does, call(SYS_WRITE, [3, two, 2])],
                &stat,
                &[
                    limits(many),
                    call(SYS_CLOSE, [3]),
                    call(SYS_OPEN, [about, 0]),
                    call(SYS_READ, [3, TO, READ]),
                    call(SYS_WRITE, [1, TO, READ]),
                ],
            ]
            .concat();
            let launch = with_a_root((RootIs::Writable, &[]), c"/", &steps, &texts);
            let (said, answers) = runs_in(&mut host, image(), job, &launch);
            assert_eq!(answers[3..5], [hears, writes], "{what}: what it hears");
            let (stats, bytes) = said.split_at(2 * STAT);
            let [before, after] = [0, 1].map(|n| -> u64 {
                let words: [u64; STAT / 8] = Cursor::new(&stats[n * STAT..]).take().expect("all");
                words[CHANGED]
            });
            assert_eq!(after != before, new.is_some(), "{what}: has it changed?");
            if about == file {
                let len = usize::try_from(answers[10]).expect("it reads");
                let is = new.unwrap_or("xxxxxxxxx");
                assert_eq!(bytes[..len], *is.as_bytes(), "{what}: what is in it")
            }
        }
        stop(host)
    })
}
/// A list of a folder in the image ends at the name that was last when it began, also if a program makes another one there meanwhile *(record: `list_places`,
/// in a folder that only the container has)*. The next list has both the image's names and the new one.
#[test]
fn a_list_of_a_root_has_an_end() {
    alone("mounting::tests::root::a_list_of_a_root_has_an_end", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [here, new] = [".", "new"].map(|path| texts.at(path));
        // A head of 19 bytes, a name with a zero behind it, and up to 8 bytes together. First come a folder's own two.
        const SHORT: u32 = 24;
        const OWN: u32 = 2 * SHORT;
        const COVERED: u32 = 32;
        let reads = |len| call(SYS_GETDENTS64, [3, TO, len]);
        let rows = [
            ("the list", call(SYS_OPEN, [here, 0]), 3),
            ("up to the folder itself", reads(SHORT), SHORT),
            ("up to the one above it", reads(SHORT), SHORT),
            ("a new name", call(SYS_MKDIR, [new, 0o755]), 0),
            ("what was there by then", reads(512), COVERED),
            ("no more", reads(512), 0),
            ("the beginning", call(SYS_LSEEK, [3, 0, 0]), 0),
            ("all of them", reads(512), OWN + COVERED + SHORT),
        ];
        let steps = rows.map(|(_, step, _)| step);
        let what = with_a_root((RootIs::Writable, &[]), c"/other", &steps, &texts);
        let (_, answers) = runs_in(&mut host, image(), 1, &what);
        assert!(answers.len() >= rows.len(), "{answers:?}");
        for ((what, _, wants), is) in rows.iter().zip(answers) {
            assert_eq!(is, i64::from(*wants), "{what}")
        }
        stop(host)
    })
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

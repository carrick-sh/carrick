//! What makes a name and what takes one away, on the fake CPU. The ladder's `makes_names` has what Linux says to each kind of path, and compares it on a
//! whole machine. Here is what it can't ask, such as a path that ends with a link.
extern crate std;

use crate::{
    calls::{DATA, PAGE, Texts, boot_on, call, no, runs_in},
    mounting::tests::{STAT, at, image, mounted, says},
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Host, Step},
    hosted::stop,
};
use carrick_linux::{About, Packer, TreePath};
use carrick_linux_abi::{Errno, Gid, Mode, MountAt, Programs, Uid, x86_64::*};
use carrick_wire::{Cursor, WallTime};
use core::ffi::CStr;
use std::vec::Vec;

/// Where a call puts its answer.
const TO: u32 = DATA + PAGE as u32;
const O_CREAT: u32 = 0o100;
const O_EXCL: u32 = 0o200;
const O_NOFOLLOW: u32 = 0o400000;
const O_TMPFILE: u32 = 0o20200000;
const RDWR: u32 = 2;
const F_GETFL: u32 = 3;
const AT_REMOVEDIR: u32 = 0x200;
const AT_EMPTY_PATH: u32 = 0x1000;
const AT_FDCWD: u32 = -100_i32 as u32;

/// A call, and what it has to say.
pub(crate) type Row = (&'static str, Step, i64);
/// Runs a program that makes these calls in `/folder`, a tree in memory. It gives back what the program has written.
pub(crate) fn each_says(
    host: &mut Host,
    image: (Packer<'_>, u32),
    rows: &[Row],
    texts: &Texts,
) -> Vec<u8> {
    each_says_where(host, image, at(c"/folder"), rows, texts)
}
/// The same with another kind of mount at `/folder`.
pub(crate) fn each_says_where(
    host: &mut Host,
    (image, job): (Packer<'_>, u32),
    mount: MountAt<'_>,
    rows: &[Row],
    texts: &Texts,
) -> Vec<u8> {
    let steps: Vec<_> = rows.iter().map(|(_, step, _)| *step).collect();
    let what = mounted(&[mount], c"/folder", &steps, texts);
    let (said, answers) = runs_in(host, image, job, &what);
    assert!(answers.len() >= rows.len(), "{answers:?}");
    for ((what, _, wants), is) in rows.iter().zip(answers) {
        assert_eq!(is, *wants, "{what}")
    }
    said
}
/// The image of [`image`], with a link in its root to a name in the mount that nobody has yet.
fn with_a_link() -> Packer<'static> {
    let mut packer = image();
    let about = About {
        user: Uid(0),
        group: Gid(0),
        mode: Mode(0o777),
        modified: WallTime(0),
    };
    let path = TreePath::new("/to_new").expect("a path");
    let made = packer.link(&path, about, b"folder/new");
    made.expect("there is room");
    packer
}

/// `mkdir`, `rmdir` and `unlink` mean the link itself. `open` follows it, makes what it leads to, and opens what is there by then.
#[test]
fn a_link_at_the_end_is_followed_only_by_open() {
    alone(
        "names::tests::a_link_at_the_end_is_followed_only_by_open",
        || {
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let [link, slash, new, to_folder] =
                ["/to_new", "/to_new/", "new", "/to_folder/"].map(|path| texts.at(path));
            let [there, read_only, missing, link_is_last] =
                [Errno::EEXIST, Errno::EROFS, Errno::ENOENT, Errno::ELOOP].map(no);
            let makes = |path, flags| call(SYS_OPEN, [path, O_CREAT | RDWR | flags, 0o644]);
            let rows = [
                ("mkdir of a link", call(SYS_MKDIR, [link, 0o755]), there),
                (
                    "mkdir of a link and a slash",
                    call(SYS_MKDIR, [slash, 0o755]),
                    there,
                ),
                (
                    "mkdir of a link to a folder",
                    call(SYS_MKDIR, [to_folder, 0o755]),
                    there,
                ),
                // The root is only for reading, and that is said before anybody looks at the name.
                ("rmdir of a link", call(SYS_RMDIR, [to_folder]), read_only),
                ("unlink of a link", call(SYS_UNLINK, [link]), read_only),
                ("nobody has it yet", call(SYS_STAT, [new, TO]), missing),
                ("O_EXCL doesn't follow it", makes(link, O_EXCL), there),
                (
                    "O_NOFOLLOW doesn't either",
                    makes(link, O_NOFOLLOW),
                    link_is_last,
                ),
                ("it leads to a new name", makes(link, 0), 3),
                ("that is there now", call(SYS_STAT, [new, TO]), 0),
                ("it leads to a file", makes(link, 0), 4),
                ("so does its name", makes(new, 0), 5),
                ("but it's not new any more", makes(new, O_EXCL), there),
            ];
            each_says(&mut host, (with_a_link(), 1), &rows, &texts);
            stop(host)
        },
    )
}

/// What a program sees of a mount is that it's a folder, and that its name stays.
#[test]
fn a_mount_keeps_its_name() {
    alone("names::tests::a_mount_keeps_its_name", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [b, new, a] = ["a/b", "a/b/new", "a"].map(|path| texts.at(path));
        let [busy, folder, there] = [Errno::EBUSY, Errno::EISDIR, Errno::EEXIST].map(no);
        let rows: [Row; 6] = [
            ("rmdir", call(SYS_RMDIR, [b]), busy),
            ("unlink", call(SYS_UNLINK, [b]), folder),
            ("mkdir", call(SYS_MKDIR, [b, 0o755]), there),
            ("mkdir in it", call(SYS_MKDIR, [new, 0o755]), 0),
            // The tree below has the name too, so its folder isn't empty.
            (
                "rmdir of the one above",
                call(SYS_RMDIR, [a]),
                no(Errno::ENOTEMPTY),
            ),
            ("rmdir in it", call(SYS_RMDIR, [new]), 0),
        ];
        let steps = rows.map(|(_, step, _)| step);
        let mounts = [at(c"/folder"), at(c"/folder/a/b")];
        let what = mounted(&mounts, c"/folder", &steps, &texts);
        let (_, answers) = runs_in(&mut host, image(), 1, &what);
        for ((what, _, wants), is) in rows.iter().zip(answers) {
            assert_eq!(is, *wants, "{what} where something is mounted")
        }
        stop(host)
    })
}

/// Only its own kind, each of the two.
#[test]
fn each_takes_only_its_own_kind() {
    alone("names::tests::each_takes_only_its_own_kind", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [file, folder] = ["file", "a_folder"].map(|path| texts.at(path));
        let cwd = (-100i32).cast_unsigned();
        let unlinks = |path, flags| call(SYS_UNLINKAT, [cwd, path, flags]);
        let rows = [
            ("a file", call(SYS_OPEN, [file, O_CREAT | RDWR, 0o644]), 3),
            ("a folder", call(SYS_MKDIR, [folder, 0o755]), 0),
            (
                "mkdir of what is there",
                call(SYS_MKDIR, [folder, 0o755]),
                no(Errno::EEXIST),
            ),
            (
                "unlink of a folder",
                call(SYS_UNLINK, [folder]),
                no(Errno::EISDIR),
            ),
            ("the folder is there", call(SYS_ACCESS, [folder, 0]), 0),
            (
                "rmdir of a file",
                unlinks(file, AT_REMOVEDIR),
                no(Errno::ENOTDIR),
            ),
            ("the file is there", call(SYS_ACCESS, [file, 0]), 0),
            (
                "a flag that there isn't",
                unlinks(file, 1),
                no(Errno::EINVAL),
            ),
            ("unlink of a file", unlinks(file, 0), 0),
            ("rmdir of a folder", unlinks(folder, AT_REMOVEDIR), 0),
            (
                "both have gone",
                call(SYS_RMDIR, [folder]),
                no(Errno::ENOENT),
            ),
        ];
        each_says(&mut host, (image(), 1), &rows, &texts);
        stop(host)
    })
}

/// The program's mask takes rights away, and a folder that gives its group gives it to all that is made in it.
#[test]
fn what_is_new_has_its_rights() {
    alone("names::tests::what_is_new_has_its_rights", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [file, folder, gives] = ["file", "a_folder", "gives"].map(|path| texts.at(path));
        let [in_it, inner] = ["gives/file", "gives/inner"].map(|path| texts.at(path));
        let makes = |path, rights| call(SYS_OPEN, [path, O_CREAT | RDWR, rights]);
        let stat = |path| {
            let [asks, says] = says(SYS_STAT, path, STAT);
            [("stat", asks, 0), ("its words", says, STAT as i64)]
        };
        let rows = [
            &[
                ("umask", call(SYS_UMASK, [0o27]), 0o22),
                ("a file", makes(file, 0o7777), 3),
                ("a folder", call(SYS_MKDIR, [folder, 0o7777]), 0),
                ("one that gives", call(SYS_MKDIR, [gives, 0o755]), 0),
                ("its group", call(SYS_CHOWN, [gives, 5, 7]), 0),
                ("its rights", call(SYS_CHMOD, [gives, 0o2755]), 0),
                ("a file in it", makes(in_it, 0o666), 4),
                ("a folder in it", call(SYS_MKDIR, [inner, 0o777]), 0),
            ][..],
            &stat(file),
            &stat(folder),
            &stat(in_it),
            &stat(inner),
        ]
        .concat();
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        let is: Vec<_> = said.chunks(STAT).map(owner_of).collect();
        let want = [
            (0o107_750, 0, 0),
            (0o041_750, 0, 0),
            (0o100_640, 0, 7),
            (0o042_750, 0, 7),
        ];
        assert_eq!(is, want, "the rights, the user and the group");
        stop(host)
    })
}
/// mknod(2) makes whatever has a name but folders and links. A pipe and a file have no device, whatever number comes with them.
#[test]
fn mknod_makes_each_kind() {
    alone("names::tests::mknod_makes_each_kind", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let names = ["pipe", "null", "disk", "file", "socket", "nothing"];
        let paths = names.map(|path| texts.at(path));
        let [slash, mount] = ["slash/", "/folder"].map(|path| texts.at(path));
        let modes = [0o017_777, 0o020_666, 0o060_600, 0o100_644, 0o140_755, 0o004];
        const NULL: u32 = 0x103;
        let makes = |path, mode| call(SYS_MKNOD, [path, mode, NULL]);
        let [there, never, unknown, missing] =
            [Errno::EEXIST, Errno::EPERM, Errno::EINVAL, Errno::ENOENT].map(no);
        let opens = |path| call(SYS_OPEN, [path, 0, 0]);
        let mut rows = std::vec![("umask", call(SYS_UMASK, [0o27]), 0o22)];
        rows.extend(
            (names.into_iter().zip(paths).zip(modes))
                .map(|((name, path), mode)| (name, makes(path, mode), 0)),
        );
        rows.extend([
            ("one that is there", makes(paths[0], 0o010_644), there),
            ("a folder", makes(slash, 0o040_755), never),
            ("a link", makes(slash, 0o120_777), unknown),
            ("a kind that there isn't", makes(slash, 0o030_777), unknown),
            ("a slash behind its name", makes(slash, 0o010_644), missing),
            ("where something is mounted", makes(mount, 0o010_644), there),
            ("a device opens", opens(paths[1]), no(Errno::EACCES)),
            ("a socket opens", opens(paths[4]), no(Errno::ENXIO)),
            ("a file opens", opens(paths[3]), 3),
        ]);
        rows.extend(paths.into_iter().flat_map(|path| {
            let [asks, says] = says(SYS_STAT, path, STAT);
            [("stat", asks, 0), ("its words", says, STAT as i64)]
        }));
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        let is: Vec<_> = said
            .chunks(STAT)
            .map(|stat| {
                let its = crate::mounting::tests::its(stat);
                // `st_rdev` in `struct stat`.
                let words: [u64; STAT / 8] = Cursor::new(stat).take().expect("all of it");
                (its.mode, words[5])
            })
            .collect();
        let want = [
            (0o017_750, 0),
            (0o020_640, NULL.into()),
            (0o060_600, NULL.into()),
            (0o100_640, 0),
            (0o140_750, 0),
            (0o100_000, 0),
        ];
        assert_eq!(is, want, "the kind with its rights, and the device");
        stop(host)
    })
}
fn owner_of(stat: &[u8]) -> (u64, u64, u64) {
    let its = crate::mounting::tests::its(stat);
    (its.mode, its.user, its.group)
}
/// When it was read, written and changed, each with seconds and nanoseconds: `struct stat` in stat(2).
pub(crate) fn times_of(stat: &[u8]) -> [[i64; 2]; 3] {
    let words: [i64; STAT / 8] = Cursor::new(stat).take().expect("all of it");
    [9, 11, 13].map(|at| [words[at], words[at + 1]])
}

/// `O_TMPFILE`: no folder has the file, and it takes bytes. It gets one name by its descriptor, and from then on it's a file like any other. With `O_EXCL` it
/// never gets one.
#[test]
fn a_file_without_a_name_gets_one() {
    alone("names::tests::a_file_without_a_name_gets_one", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [here, file, second, nothing, root, proc] =
            [".", "file", "second", "", "/", "/proc"].map(|path| texts.at(path));
        let missing = no(Errno::ENOENT);
        let makes = |folder, flags| call(SYS_OPEN, [folder, O_TMPFILE | RDWR | flags, 0o766]);
        let named = |fd, name| call(SYS_LINKAT, [fd, nothing, AT_FDCWD, name, AT_EMPTY_PATH]);
        let runs = |path| call(SYS_EXECVE, [path, 0, 0]);
        let rows = [
            ("in an image", makes(root, 0), no(Errno::EROFS)),
            ("in /proc", makes(proc, 0), no(Errno::EOPNOTSUPP)),
            ("in what is no folder", makes(file, 0), missing),
            ("one in a folder", makes(here, 0), 3),
            // Asked once, on Linux 6.12.
            (
                "how it was opened",
                call(SYS_FCNTL, [3, F_GETFL]),
                0o20_300_002,
            ),
            ("it takes bytes", call(SYS_WRITE, [3, DATA, 5]), 5),
            ("and has them", call(SYS_PREAD64, [3, TO, 8, 0]), 5),
            ("no folder has it", call(SYS_ACCESS, [file, 0]), missing),
            ("its first name", named(3, file), 0),
            ("there it is", call(SYS_ACCESS, [file, 0]), 0),
            ("a second name", call(SYS_LINK, [file, second]), 0),
            ("whoever writes to it", runs(file), no(Errno::ETXTBSY)),
            ("one in a file", makes(file, 0), no(Errno::ENOTDIR)),
            ("with O_EXCL", makes(here, O_EXCL), 4),
            ("a taken name", named(4, file), no(Errno::EEXIST)),
            ("it never gets a name", named(4, texts.at("never")), missing),
            ("one name goes", call(SYS_UNLINK, [file]), 0),
            ("and the other one", call(SYS_UNLINK, [second]), 0),
            ("it gets none again", named(3, file), missing),
        ];
        let may_run = MountAt {
            programs: Programs::MayRun,
            ..at(c"/folder")
        };
        let steps: Vec<_> = rows.iter().map(|(_, step, _)| *step).collect();
        let what = mounted(&[may_run], c"/folder", &steps, &texts);
        let (_, answers) = runs_in(&mut host, image(), 1, &what);
        for ((what, _, wants), is) in rows.iter().zip(answers) {
            assert_eq!(is, *wants, "{what}")
        }

        let mut steps = Vec::from([makes(here, 0)]);
        steps.extend(says(SYS_FSTAT, 3, STAT));
        let what = mounted(&[at(c"/folder")], c"/folder", &steps, &texts);
        let (said, _) = runs_in(&mut host, image(), 2, &what);
        let (mode, user, group) = owner_of(&said);
        assert_eq!((mode, user, group), (0o100_744, 0, 0), "its rights");
        for [seconds, _] in times_of(&said) {
            assert_ne!(seconds, 0, "it has times of its own")
        }
        stop(host)
    })
}
/// The folder that the kernel makes for a mount is as new as the container. The one in it is made after it, and that writes to this one: so the clock may
/// have gone on between the first of its times and the other two.
#[test]
fn a_folder_for_a_mount_has_a_time() {
    alone("names::tests::a_folder_for_a_mount_has_a_time", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let a = texts.at("/folder/a");
        let mounts = [at(c"/folder"), at(c"/folder/a/b")];
        let here: &CStr = c"/folder";
        let what = mounted(&mounts, here, &says(SYS_STAT, a, STAT), &texts);
        let (said, _) = runs_in(&mut host, image(), 1, &what);
        let [read, written, changed] = times_of(&said);
        assert!(read[0] > 1 << 30, "a folder made for a mount: {read:?}");
        assert_eq!(written, changed, "a new name in it sets both");
        assert!(written >= read, "it was made before: {read:?} {written:?}");
        stop(host)
    })
}
/// The last that anybody has of a folder or a file without a name is a process that ends: its working folder, or an open file. All of it goes with it.
#[test]
fn what_has_no_name_goes_with_its_last_user() {
    alone(
        "names::tests::what_has_no_name_goes_with_its_last_user",
        || {
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let [a, b, c, up, file] =
                ["a", "a/b", "a/b/c", "/folder/a/b/c", "file"].map(|path| texts.at(path));
            let [above, top] = ["/folder/a/b", "/folder/a"].map(|path| texts.at(path));
            let makes = |path| call(SYS_OPEN, [path, O_CREAT | RDWR, 0o644]);
            let rows = [
                ("a", call(SYS_MKDIR, [a, 0o755]), 0),
                ("b", call(SYS_MKDIR, [b, 0o755]), 0),
                ("c", call(SYS_MKDIR, [c, 0o755]), 0),
                ("a file", makes(file), 3),
                ("its name goes", call(SYS_UNLINK, [file]), 0),
                ("into c", call(SYS_CHDIR, [up]), 0),
                ("c goes", call(SYS_RMDIR, [up]), 0),
                ("b goes", call(SYS_RMDIR, [above]), 0),
                ("a goes", call(SYS_RMDIR, [top]), 0),
            ];
            for job in 1..=3 {
                each_says(&mut host, (image(), job), &rows, &texts);
            }
            stop(host)
        },
    )
}
/// A container ends whose tree has more names than go in one part, and its last process still stands in one of its folders.
#[test]
fn a_tree_with_many_names_goes_with_who_stands_in_it() {
    alone(
        "names::tests::a_tree_with_many_names_goes_with_who_stands_in_it",
        || {
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let paths: [u32; 90] = core::array::from_fn(|n| texts.at(&std::format!("/folder/{n}")));
            let makes = paths.map(|path| ("makes one", call(SYS_MKDIR, [path, 0o755]), 0));
            let stands = ("stands in it", call(SYS_CHDIR, [paths[50]]), 0);
            let rows = [&makes[..], &[stands]].concat();
            for job in 1..=3 {
                each_says(&mut host, (image(), job), &rows, &texts);
            }
            stop(host)
        },
    )
}

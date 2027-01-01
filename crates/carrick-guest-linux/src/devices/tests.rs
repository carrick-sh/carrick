//! What programs find in `/dev`, on the fake CPU. The record `devices` has what Linux 7.0 says, and what isn't in there was asked in Docker 26 on
//! Linux 6.12.
extern crate std;

use crate::{
    calls::{DATA, PAGE, Texts, boot_on, boot_on_with, call, file_with, no, runs, runs_in},
    mounting::tests::{
        Its, NODEV, NOEXEC, NOSUID, RELATIME, STAT, STATFS, TMPFS, VALID, Words, its, lists, names,
        says,
    },
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::Step,
    hosted::{File, linux_files, stop},
};
use carrick_linux::{About, Packer, Special, TreePath};
use carrick_linux_abi::{Device, Errno, Features, Gid, Mode, Uid, x86_64::*};
use carrick_wire::{Cursor, WallTime, bytes_of};
use std::vec::Vec;

const ALL: [&str; 5] = [
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
];
/// The device that is open. Nothing else is.
const FD: u32 = 3;
/// Where the answers go: a page that ends where the program's memory does.
const TO: u32 = DATA + PAGE as u32;
const HOLE: u32 = TO + PAGE as u32;
/// This many bytes are before the hole.
const SOME: i64 = 10;
const BEFORE_THE_HOLE: u32 = HOLE - SOME as u32;
const READS_AND_WRITES: u32 = 2;

/// All of `/dev`, and what each is. An image may have something else there, and nobody sees that.
#[test]
fn each_is_in_dev() {
    alone("devices::tests::each_is_in_dev", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let (dev, shm) = (texts.at("/dev"), texts.at("/dev/shm"));
        let hidden = texts.at("/dev/mine");
        let devices = ALL.map(|path| texts.at(path));
        let of_each = devices.map(|path| says(SYS_STAT, path, STAT)).concat();
        let steps = [
            &of_each[..],
            &says(SYS_STAT, dev, STAT),
            &says(SYS_STAT, shm, STAT),
            &says(SYS_STATFS, dev, STATFS),
            &says(SYS_STATFS, shm, STATFS),
            &lists(dev),
            &[call(SYS_STAT, [hidden, TO])],
        ]
        .concat();
        let about = About {
            user: Uid(7),
            group: Gid(8),
            mode: Mode(0o600),
            modified: WallTime(0),
        };
        let mut image = Packer::new();
        let dev = TreePath::new("/dev").expect("a path");
        let may = About {
            mode: Mode(0o755),
            ..about
        };
        image.folder(&dev, may).expect("there is room");
        for path in ["/dev/mine", "/dev/null"] {
            let path = TreePath::new(path).expect("a path");
            let null = Special::Characters(Device::NULL);
            image.device(&path, about, null).expect("there is room");
        }
        let what = linux_files(
            Features::default(),
            &[File::unnamed(&file_with(&steps, &texts.0, 2 * PAGE))],
        );
        let (said, answers) = runs_in(&mut host, image, 1, &what);
        let (stats, said) = said.split_at((ALL.len() + 2) * STAT);
        let all: Vec<Its> = stats.chunks(STAT).map(its).collect();
        let of_tree = all[ALL.len()].device;
        let want = |mode| Its {
            device: of_tree,
            mode,
            user: 0,
            group: 0,
        };
        for (path, one) in ALL.iter().zip(&all) {
            assert_eq!(*one, want(0o020_666), "what {path} is");
        }
        let numbers = stats.chunks(STAT).map(|stat| {
            let words: [u64; STAT / 8] = Cursor::new(stat).take().expect("all of it");
            words[5]
        });
        let numbers: Vec<u64> = numbers.take(ALL.len()).collect();
        assert_eq!(
            numbers,
            [0x103, 0x105, 0x107, 0x108, 0x109],
            "which devices"
        );
        assert_eq!(all[ALL.len()], want(0o040_755), "/dev");
        let shm = &all[ALL.len() + 1];
        assert_ne!(shm.device, of_tree, "/dev/shm is a device of its own");
        let all_may = Its {
            device: shm.device,
            ..want(0o041_777)
        };
        assert_eq!(*shm, all_may, "/dev/shm");
        let (both, list) = said.split_at(2 * STATFS);
        let mut both = Cursor::new(both);
        let [dev, shm]: [Words; 2] = [(); 2].map(|()| both.take().expect("all of it"));
        assert_eq!([dev[0], shm[0]], [TMPFS; 2], "what kind they are");
        // This machine has less memory than the 64 MiB that each of them may have.
        let fits = [dev[2], shm[2]].map(|pages| pages * PAGE as u64);
        assert!(
            fits.iter().all(|fits| (1 << 20..64 << 20).contains(fits)),
            "how much fits: {fits:?}"
        );
        let usual = NOSUID | VALID | RELATIME;
        assert_eq!(dev[10], usual, "the flags of /dev");
        assert_eq!(shm[10], usual | NODEV | NOEXEC, "the flags of /dev/shm");
        let want = [
            ".", "..", "full", "null", "random", "shm", "urandom", "zero",
        ];
        assert_eq!(names(list), want, "what is in /dev");
        assert_eq!(answers.last(), Some(&-2), "what the image has in /dev");
        stop(host)
    })
}

/// Each of the two trees holds 64 MiB. In this machine there would be room for more.
#[test]
fn dev_has_a_limit() {
    alone("devices::tests::dev_has_a_limit", || {
        let mut host = boot_on_with(1, 256 << 20);
        let mut texts = Texts::default();
        let both = ["/dev", "/dev/shm"];
        let steps = both.map(|path| says(SYS_STATFS, texts.at(path), STATFS));
        let what = linux_files(
            Features::default(),
            &[File::unnamed(&file_with(
                &steps.concat(),
                &texts.0,
                2 * PAGE,
            ))],
        );
        let (said, _) = runs_in(&mut host, Packer::new(), 1, &what);
        for (path, said) in both.iter().zip(said.chunks(STATFS)) {
            let words: Words = Cursor::new(said).take().expect("all of it");
            assert_eq!(words[2] << 12, 64 << 20, "how much fits into {path}")
        }
        stop(host)
    })
}
/// A device of an image opens only if it is one of ours, and that is a character device. And none of ours goes past the page cache.
#[test]
fn what_doesnt_open() {
    alone("devices::tests::what_doesnt_open", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [block, null] = ["/block", "/dev/null"].map(|path| texts.at(path));
        let opens = |path, flags| call(SYS_OPEN, [path, READS_AND_WRITES | flags]);
        let rows = [
            ("a block device", opens(block, 0), no(Errno::ENXIO)),
            ("O_DIRECT", opens(null, 0o40000), no(Errno::EINVAL)),
            ("the null device", opens(null, 0), FD.into()),
        ];
        let steps = rows.map(|(_, step, _)| step);
        let about = About {
            user: Uid(0),
            group: Gid(0),
            mode: Mode(0o666),
            modified: WallTime(0),
        };
        let mut image = Packer::new();
        let path = TreePath::new("/block").expect("a path");
        let made = image.device(&path, about, Special::Blocks(Device::NULL));
        made.expect("there is room");
        let what = linux_files(
            Features::default(),
            &[File::unnamed(&file_with(&steps, &texts.0, 2 * PAGE))],
        );
        let (_, answers) = runs_in(&mut host, image, 1, &what);
        for ((what, _, wants), is) in rows.iter().zip(answers) {
            assert_eq!(is, *wants, "{what}")
        }
        stop(host)
    })
}

/// A call, and what comes of it for each of [`ALL`].
struct Row(&'static str, Step, [i64; 5]);

#[test]
fn each_answers_as_on_linux() {
    alone("devices::tests::each_answers_as_on_linux", || {
        let mut host = boot_on(1);
        let [fault, full, seek] = [Errno::EFAULT, Errno::ENOSPC, Errno::EINVAL].map(no);
        let [terminal, not_now] = [Errno::ENOTTY, Errno::EINVAL].map(no);
        let some = SOME;
        // What poll(2) is asked: this descriptor, and everything.
        const ASKED: u32 = DATA + 1024;
        const FOUND: u32 = ASKED + 6;
        let pieces = DATA + 1040;
        let same = |answer| [answer; 5];
        let write = |from, len| call(SYS_WRITE, [FD, from, len]);
        let read = |to, len| call(SYS_READ, [FD, to, len]);
        let rows = [
            Row("it reads", read(TO, 64), [0, 64, 64, 64, 64]),
            Row("and says it", call(SYS_WRITE, [1, TO, 64]), same(64)),
            Row(
                "a read of a page and more",
                read(TO - 1024, 5120),
                [0, 5120, 5120, 5120, 5120],
            ),
            Row(
                "a read to nowhere",
                read(HOLE, 8),
                [0, fault, fault, fault, fault],
            ),
            Row(
                "a read into a hole",
                read(BEFORE_THE_HOLE, 100),
                [0, some, some, some, some],
            ),
            Row("a read of nothing", read(HOLE, 0), same(0)),
            Row(
                "a read of two pieces",
                call(SYS_READV, [FD, pieces, 2]),
                [0, 12, 12, 12, 12],
            ),
            Row("it takes", write(TO, 64), [64, 64, full, 64, 64]),
            Row(
                "a write from nowhere",
                write(HOLE, 8),
                [8, 8, full, fault, fault],
            ),
            Row(
                "a write from a hole",
                write(BEFORE_THE_HOLE, 100),
                [100, 100, full, some, some],
            ),
            Row("a write of nothing", write(HOLE, 0), [0, 0, full, 0, 0]),
            Row(
                "a write of two pieces",
                call(SYS_WRITEV, [FD, pieces, 2]),
                [12, 12, full, 12, 12],
            ),
            Row(
                "a write of no pieces",
                call(SYS_WRITEV, [FD, pieces, 0]),
                same(0),
            ),
            Row("seek to 7", call(SYS_LSEEK, [FD, 7, 0]), same(0)),
            Row("seek from its end", call(SYS_LSEEK, [FD, 0, 2]), same(0)),
            Row(
                "a seek that there isn't",
                call(SYS_LSEEK, [FD, 0, 9]),
                same(seek),
            ),
            Row(
                "a read at 100",
                call(SYS_PREAD64, [FD, TO, 4, 100]),
                [0, 4, 4, 4, 4],
            ),
            Row(
                "a read at 100 to nowhere",
                call(SYS_PREAD64, [FD, HOLE, 4, 100]),
                [0, fault, fault, fault, fault],
            ),
            Row(
                "it's a terminal",
                call(SYS_IOCTL, [FD, 0x5401, TO]),
                [terminal, terminal, terminal, not_now, not_now],
            ),
            Row(
                "how much there is",
                call(SYS_IOCTL, [FD, 0x541b, TO]),
                [terminal, terminal, terminal, not_now, not_now],
            ),
            Row("no waiting", call(SYS_FCNTL, [FD, 4, 0o4000]), same(0)),
            Row("its flags", call(SYS_FCNTL, [FD, 3, 0]), same(0o104_002)),
            Row("O_DIRECT", call(SYS_FCNTL, [FD, 4, 0o40000]), same(not_now)),
            // Nobody has written yet how the last two would say that they have bytes, and the others never say so, on Linux either.
            Row(
                "O_ASYNC",
                call(SYS_FCNTL, [FD, 4, 0o20000]),
                [0, 0, 0, no(Errno::ENOSYS), no(Errno::ENOSYS)],
            ),
            Row("poll", call(SYS_POLL, [ASKED, 1, 0]), same(1)),
            Row("and says it", call(SYS_WRITE, [1, FOUND, 2]), same(2)),
        ];
        for (job, path) in (1..).zip(ALL) {
            let which = job as usize - 1;
            let mut texts = Texts::default();
            let path_at = texts.at(path);
            let steps: Vec<Step> = [call(SYS_OPEN, [path_at, READS_AND_WRITES])]
                .into_iter()
                .chain(rows.iter().map(|Row(_, step, _)| *step))
                .collect();
            texts.0.resize((TO - DATA) as usize, 0);
            let mut put = |at: u32, bytes: &[u8]| {
                let at = (at - DATA) as usize;
                texts.0[at..][..bytes.len()].copy_from_slice(bytes)
            };
            put(ASKED, bytes_of(&FD));
            put(ASKED + 4, bytes_of(&0x145u16));
            for (n, (to, len)) in (0..).zip([(TO, 4u64), (TO + 100, 8)]) {
                put(pieces + n * 16, bytes_of(&u64::from(to)));
                put(pieces + n * 16 + 8, bytes_of(&len));
            }
            // Something is there that is no zero.
            texts.0.resize((TO - DATA) as usize + 64, 7);
            let file = file_with(&steps, &texts.0, 2 * PAGE);
            let what = linux_files(Features::default(), &[File::unnamed(&file)]);
            let (said, answers) = runs(&mut host, job, &what);
            assert_eq!(answers.first(), Some(&FD.into()), "{path} opens");
            assert_eq!(answers.len(), rows.len() + 1, "{path}");
            for (Row(what, _, want), said) in rows.iter().zip(&answers[1..]) {
                assert_eq!(*said, want[which], "{path}: {what}")
            }
            let (bytes, found) = said.split_at(64);
            let want = if path == "/dev/random" { 0x41 } else { 0x145 };
            assert_eq!(found, bytes_of::<u16>(&want), "{path}: what poll finds");
            let is = |byte| bytes.iter().all(|one| *one == byte);
            match path {
                "/dev/null" => assert!(is(7), "{path} writes nothing"),
                "/dev/zero" | "/dev/full" => assert!(is(0), "{path} has zeros"),
                _ => assert!(!is(7) && !is(0), "{path} has random bytes"),
            }
        }
        stop(host)
    })
}

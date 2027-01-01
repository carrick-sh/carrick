//! What `statfs` says of an image that no record can have, because Docker has its images on another kind of file system.
extern crate std;

use crate::{
    attributes::tests::tree,
    calls::{DATA, Texts, boot_on, call, program, runs_in},
};
use carrick_ladder::{alone::alone, hosted::stop};
use carrick_linux::{About, Contents, Packer, TreePath};
use carrick_linux_abi::{Gid, Mode, StatX86, Statfs, Uid, x86_64::*};
use carrick_wire::{Cursor, WallTime};
use std::{format, vec, vec::Vec};

/// Of these numbers, the sixth is how many files there are, and the eighth is the device: `struct statfs` in statfs(2).
type Words = [u64; size_of::<Statfs>() / 8];

/// `tree`, and one more file.
fn one_more() -> Packer<'static> {
    let mut packer = tree();
    let about = About {
        user: Uid(0),
        group: Gid(0),
        mode: Mode(0o644),
        modified: WallTime(0),
    };
    let path = TreePath::new("/one_more").expect("a path");
    let added = packer.file(&path, about, Contents::Here(vec![b'x'; 5000]));
    added.expect("a new name");
    packer
}
/// All that is in an image is on one device, and `statfs` says the same number as `stat`. With one file more, it counts one more.
#[test]
fn statfs_agrees_with_stat() {
    alone("file_systems::tests::statfs_agrees_with_stat", || {
        const TO: u32 = DATA + 2048;
        const FIRST: u32 = 3;
        let mut host = boot_on(1);
        let (mut job, mut files) = (0, [0; 2]);
        for path in ["/", "/file", "/folder", "/null"] {
            for (n, packer) in [tree(), one_more()].into_iter().enumerate() {
                let mut texts = Texts::default();
                let at = texts.at(path);
                let write = |len: usize| call(SYS_WRITE, [1, TO, len as u32]);
                let steps = [
                    call(SYS_STAT, [at, TO]),
                    write(size_of::<StatX86>()),
                    call(SYS_STATFS, [at, TO]),
                    write(size_of::<Statfs>()),
                    call(SYS_OPEN, [at, 0]),
                    call(SYS_FSTATFS, [FIRST, TO]),
                    write(size_of::<Statfs>()),
                ];
                job += 1;
                let (out, answers) = runs_in(&mut host, packer, job, &program(&steps, &texts.0));
                assert!(answers.iter().all(|one| *one >= 0), "{path}: {answers:?}");
                let (stat, both) = out.split_at(size_of::<StatX86>());
                let device: u64 = Cursor::new(stat).take().expect("a number");
                let mut both = Cursor::new(both);
                let [by_path, open]: [Words; 2] = [(); 2].map(|()| both.take().expect("all of it"));
                let what = format!("the device of {path}");
                // A device that is open says where devices are, and not where its name is.
                if path != "/null" {
                    assert_eq!(open, by_path, "{path}, open")
                }
                assert_eq!(by_path[7], device, "{what}");
                assert_ne!(device, 0, "{what}");
                files[n] = by_path[5]
            }
            let [some, more] = files;
            assert!(some >= 12, "how many files there are: {some}");
            assert_eq!(more, some + 1, "how many files there are: one more");
        }
        stop(host)
    })
}
/// Whoever has mounted a tree has said what it is, and the tree itself knows nothing of it. A folder of an image is as large as a page there, and
/// one of `/proc` has no size (record: `proc_walk`).
#[test]
fn each_mount_says_what_it_is() {
    alone("file_systems::tests::each_mount_says_what_it_is", || {
        const TO: u32 = DATA + 2048;
        const FIRST: u32 = 3;
        /// `struct stat` on x86-64: where `st_size` is.
        const SIZE: usize = 48;
        /// statfs(2): `PROC_SUPER_MAGIC`.
        const PROC: u64 = 0x9fa0;
        let mut host = boot_on(1);
        let mut kinds = Vec::new();
        for (job, path, folder) in [(1, "/", 4096), (2, "/proc", 0)] {
            let mut texts = Texts::default();
            let at = texts.at(path);
            let write = |len: usize| call(SYS_WRITE, [1, TO, len as u32]);
            let steps = [
                call(SYS_STAT, [at, TO]),
                write(size_of::<StatX86>()),
                call(SYS_STATFS, [at, TO]),
                write(size_of::<Statfs>()),
                call(SYS_OPEN, [at, 0]),
                call(SYS_FSTATFS, [FIRST, TO]),
                write(size_of::<Statfs>()),
            ];
            let (out, answers) = runs_in(&mut host, tree(), job, &program(&steps, &texts.0));
            assert!(answers.iter().all(|one| *one >= 0), "{path}: {answers:?}");
            let (stat, both) = out.split_at(size_of::<StatX86>());
            let size: u64 = Cursor::new(&stat[SIZE..]).take().expect("a number");
            assert_eq!(size, folder, "how large the folder {path} is");
            let mut both = Cursor::new(both);
            let [by_path, open]: [Words; 2] = [(); 2].map(|()| both.take().expect("all of it"));
            assert_eq!(open, by_path, "{path}, open");
            kinds.push(by_path[0])
        }
        assert_eq!(kinds[1], PROC, "what kind /proc is");
        assert_ne!(kinds[0], PROC, "what kind the image is");
        stop(host)
    })
}

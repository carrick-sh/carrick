//! What a program hears of the file system that a file is on: statfs(2).
use crate::{Device, Programs};
use carrick_arch::PAGE;
use carrick_wire::{laid_out, low_half, record, wrong};
use core::{ffi::CStr, mem::offset_of};

/// One of them.
#[derive(Clone, Copy, Debug)]
pub struct FileSystem {
    pub kind: FileSystemKind,
    /// `st_dev` of all that is on it: stat(3type).
    pub device: Device,
    /// Whether any can run from there.
    pub programs: Programs,
    /// Bare: how many bytes are in use.
    pub bytes: u64,
    /// Bare: how many more there can be.
    pub free: u64,
    /// Bare: a count of files, folders and links.
    pub files: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileSystemKind {
    /// A packed image. Nobody can change it.
    Image,
    /// Where all pipes are. An input and an output are pipes too: pipe(7).
    Pipes,
    /// `/dev`, a tree in memory in which devices open. The null device that a program begins with is there too, as in Docker.
    Devices,
    /// `/proc` (statfs(2): `PROC_SUPER_MAGIC`).
    Proc,
    /// A tree in the machine's memory: tmpfs(5).
    Memory,
}
impl FileSystemKind {
    /// Every kind of file system this kernel has, for `/proc/filesystems`.
    pub const ALL: [FileSystemKind; 5] = [
        FileSystemKind::Image,
        FileSystemKind::Pipes,
        FileSystemKind::Devices,
        FileSystemKind::Proc,
        FileSystemKind::Memory,
    ];
    /// Whether this kind needs a block device (`proc_filesystems(5)` omits `nodev` for those).
    pub const fn needs_device(self) -> bool {
        match self {
            FileSystemKind::Image
            | FileSystemKind::Pipes
            | FileSystemKind::Devices
            | FileSystemKind::Proc
            | FileSystemKind::Memory => false,
        }
    }
    /// `f_type`. There is a name for each in statfs(2), but not for the first. That is no file system of Linux's, so it says a number that is
    /// nobody's. Programs that go by the kind take one that they don't know for one of which they know nothing. `tail -f` of Debian looks again
    /// and again whether such a file has grown, as it does on Docker's overlayfs. With the number of another file system it could rely on
    /// something that isn't there (tried with `strace` on Linux 6.12).
    ///
    /// Bare: only a program reads it.
    const fn number(self) -> u64 {
        match self {
            FileSystemKind::Image => 0x6361_7272,
            FileSystemKind::Pipes => 0x5049_5045,
            FileSystemKind::Devices | FileSystemKind::Memory => 0x0102_1994,
            FileSystemKind::Proc => 0x9fa0,
        }
    }
    /// What the lists of all mounts call it: filesystems(5). An image is no file system of Linux's, and so its name is nobody's either.
    pub const fn name(self) -> &'static CStr {
        match self {
            FileSystemKind::Image => c"carrick",
            FileSystemKind::Pipes => c"pipefs",
            FileSystemKind::Devices | FileSystemKind::Memory => c"tmpfs",
            FileSystemKind::Proc => c"proc",
        }
    }
    /// `f_flags`, but for the one that says that they are there.
    ///
    /// Bare: only a program reads them.
    fn flags(self, programs: Programs) -> u64 {
        match self {
            FileSystemKind::Image if !wrong!(AnImageCanBeWritten) => {
                Statfs::READ_ONLY | Statfs::NO_ACCESS_TIMES
            }
            // As Docker mounts one.
            FileSystemKind::Memory => {
                let all = Statfs::NO_SUID | Statfs::NO_DEVICES | Statfs::ACCESS_TIMES_SOMETIMES;
                match programs {
                    Programs::NeverRun if !wrong!(StatfsForgetsNoexec) => all | Statfs::NO_PROGRAMS,
                    Programs::NeverRun | Programs::MayRun => all,
                }
            }
            FileSystemKind::Devices if !wrong!(NoDeviceOpensInDev) => {
                Statfs::NO_SUID | Statfs::ACCESS_TIMES_SOMETIMES
            }
            FileSystemKind::Devices => Statfs::NO_SUID | Statfs::NO_DEVICES,
            FileSystemKind::Image | FileSystemKind::Pipes | FileSystemKind::Proc => 0,
        }
    }
    /// The same flags as words, in the order in which Linux writes them: mount(8). Whether somebody may write there isn't among them.
    pub fn words(self, programs: Programs) -> impl Iterator<Item = &'static CStr> {
        let flags = self.flags(programs);
        let all = [
            (Statfs::NO_SUID, c"nosuid"),
            (Statfs::NO_DEVICES, c"nodev"),
            (Statfs::NO_PROGRAMS, c"noexec"),
            (Statfs::NO_ACCESS_TIMES, c"noatime"),
            (Statfs::ACCESS_TIMES_SOMETIMES, c"relatime"),
        ];
        let its = all.into_iter().filter(move |(flag, _)| flags & flag != 0);
        its.map(|(_, word)| word)
    }
}
record! {
    /// `struct statfs` of statfs(2), on a CPU with 64 bits.
    ///
    /// Bare: only a program reads these. `kind` is one of the page's numbers. `block` and `fragment` are how many bytes a block has, and
    /// `blocks`, `free` and `for_others` count those. `files` and `free_files` are counts too. `id` is any number that no other file system
    /// has, `longest_name` is how many bytes a name can have, and `flags` are those
    /// whose names begin with ST in the page.
    pub struct Statfs {
        kind: u64,
        block: u64,
        blocks: u64,
        free: u64,
        for_others: u64,
        files: u64,
        free_files: u64,
        id: [u32; 2],
        longest_name: u64,
        fragment: u64,
        flags: u64,
        _spare: [u64; 4],
    }
}
const _: () = {
    laid_out(size_of::<Statfs>() == 120);
    laid_out(offset_of!(Statfs, id) == 56 && offset_of!(Statfs, flags) == 80);
};
impl Statfs {
    /// Nobody can write there.
    const READ_ONLY: u64 = 1;
    /// The kernel has said its flags. Without this one, a C library looks for them elsewhere. The page doesn't have it, and `strace` shows it.
    const VALID: u64 = 0x20;
    /// Nobody gets another owner's rights by running a file.
    const NO_SUID: u64 = 0x2;
    /// Nobody can open a device there.
    const NO_DEVICES: u64 = 0x4;
    /// Nobody can run a file there.
    const NO_PROGRAMS: u64 = 0x8;
    /// Only the first time after a write.
    const ACCESS_TIMES_SOMETIMES: u64 = 0x1000;
    /// No time changes when somebody reads.
    const NO_ACCESS_TIMES: u64 = 0x400;
}
impl From<FileSystem> for Statfs {
    fn from(its: FileSystem) -> Statfs {
        const BLOCK: u64 = PAGE as u64;
        let flags = its.kind.flags(its.programs);
        // No more than whole ones, or a program would be told of room that it can't have.
        let free = its.free / BLOCK;
        let Device(id) = its.device;
        Statfs {
            kind: its.kind.number(),
            block: BLOCK,
            blocks: if wrong!(BlocksAreBytes) {
                its.bytes
            } else {
                its.bytes.div_ceil(BLOCK).saturating_add(free)
            },
            free,
            for_others: free,
            files: its.files,
            free_files: 0,
            id: [low_half(id), low_half(id >> 32)],
            longest_name: 255,
            fragment: BLOCK,
            flags: flags | Statfs::VALID,
            _spare: [0; 4],
        }
    }
}

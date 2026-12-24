//! What the programs about files, and those about how a program begins, need beside `shared.rs`. It has a file of its own, so that
//! a change here changes none of the other programs, and their records hold. `mod shared_files;` takes it in, below `mod shared;`.
#![allow(dead_code)]

use crate::shared::*;
use core::ffi::CStr;

/// The strings that a program was started with: its arguments, and with the next call its environment.
pub struct Strings(*const u64);
impl Start {
    pub fn arguments(&self) -> Strings {
        // SAFETY: the number of the arguments comes before their addresses, and it's always there.
        Strings(unsafe { stack().add(1) })
    }
    /// What the kernel says about the program itself: getauxval(3) has the numbers. Nothing if it doesn't say that.
    pub fn about(&self, what: u64) -> Option<u64> {
        let mut environment = self.arguments().behind();
        while environment.next().is_some() {}
        let Strings(mut at) = environment.behind();
        // SAFETY: behind the environment there are pairs of numbers, and the last one begins with 0.
        unsafe {
            while *at != 0 {
                if *at == what {
                    return Some(*at.add(1));
                }
                at = at.add(2)
            }
        }
        None
    }
}
impl Strings {
    /// What comes behind these strings.
    pub fn behind(mut self) -> Strings {
        while self.next().is_some() {}
        // SAFETY: a 0 is behind the last address, and something always follows it.
        Strings(unsafe { self.0.add(1) })
    }
}
impl Iterator for Strings {
    type Item = &'static CStr;
    fn next(&mut self) -> Option<&'static CStr> {
        // SAFETY: each address leads to a text with a zero at its end, and none of that ever goes away. A 0 ends the list.
        unsafe {
            if *self.0 == 0 {
                return None;
            }
            let text = CStr::from_ptr(*self.0 as *const _);
            self.0 = self.0.add(1);
            Some(text)
        }
    }
}

/// The folder where a process is, instead of a descriptor: openat(2).
pub const AT_FDCWD: u64 = -100i64 as u64;
pub const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
pub const AT_EMPTY_PATH: u64 = 0x1000;
pub const LSEEK: u64 = number(8, 62);
pub const PREAD64: u64 = number(17, 67);
pub const GETCWD: u64 = number(79, 17);
pub const READLINKAT: u64 = number(267, 78);
pub const FACCESSAT: u64 = number(269, 48);
/// open(2) has the names, and these four numbers are others on each CPU.
pub const O_DIRECTORY: u64 = number(0o200000, 0o40000);
pub const O_NOFOLLOW: u64 = number(0o400000, 0o100000);
pub const O_PATH: u64 = 0o10000000;
pub const O_WRONLY: u64 = 1;
pub const O_RDWR: u64 = 2;
pub const O_CREAT: u64 = 0o100;
pub const O_EXCL: u64 = 0o200;
pub const O_TRUNC: u64 = 0o1000;
/// A new descriptor, or an error.
pub fn open(path: &CStr, flags: u64) -> i64 {
    open_from(AT_FDCWD, path, flags)
}
pub fn open_from(folder: u64, path: &CStr, flags: u64) -> i64 {
    call(OPENAT, [folder, path.as_ptr() as u64, flags, 0o644])
}
/// 1 if it could be opened, and otherwise the error. It's closed again.
#[track_caller]
pub fn opens(answer: i64) -> i64 {
    if answer < 0 {
        return answer;
    }
    must(call(CLOSE, [answer as u64]));
    1
}
pub const GETDENTS64: u64 = number(217, 61);
/// `struct stat`, as fstat(2) and the header files describe it. The order is another one on each CPU.
#[repr(C)]
#[cfg(target_arch = "x86_64")]
pub struct Stat {
    pub device: u64,
    pub inode: u64,
    pub links: u64,
    pub mode: u32,
    pub user: u32,
    pub group: u32,
    _gap: u32,
    pub which: u64,
    pub size: i64,
    pub block: i64,
    pub blocks: i64,
    pub read: [i64; 2],
    pub written: [i64; 2],
    pub changed: [i64; 2],
    _rest: [u64; 3],
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
pub struct Stat {
    pub device: u64,
    pub inode: u64,
    pub mode: u32,
    pub links: u32,
    pub user: u32,
    pub group: u32,
    pub which: u64,
    _gap: u64,
    pub size: i64,
    pub block: i32,
    _gap_2: i32,
    pub blocks: i64,
    pub read: [i64; 2],
    pub written: [i64; 2],
    pub changed: [i64; 2],
    _rest: [u32; 2],
}
impl Stat {
    /// What is at this path, or the error.
    pub fn of(folder: u64, path: &CStr, flags: u64) -> Result<Stat, i64> {
        Stat::filled(|place| call(NEWFSTATAT, [folder, path.as_ptr() as u64, place, flags]))
    }
    /// What this descriptor stands for.
    pub fn opened(file: u64) -> Result<Stat, i64> {
        Stat::filled(|place| call(FSTAT, [file, place]))
    }
    /// What another call of the family says. It gets the place.
    pub fn filled(ask: impl FnOnce(u64) -> i64) -> Result<Stat, i64> {
        // SAFETY: any bytes are numbers.
        let mut stat = unsafe { core::mem::zeroed::<Stat>() };
        match ask(&raw mut stat as u64) {
            0 => Ok(stat),
            error => Err(error),
        }
    }
    /// What kind of file it is: inode(7), `S_IFMT`, without the zeros behind it. 4 is a folder, 8 a file, and 10 a link.
    pub fn kind(&self) -> i64 {
        (self.mode >> 12 & 0o17).into()
    }
}
pub const IOCTL: u64 = number(16, 29);

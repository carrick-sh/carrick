#![no_std]
#![no_main]

//! Goes through a whole image and says what is there: a line for each name, sorted, with its kind, its rights, its owner, how many names
//! a file has, its size, when it was written, and a sum of its bytes or where a link leads. So two systems can be compared that unpack
//! the same image. It asks statx(2), getdents64(2), readlink(2) and read(2).
//!
//! **What depends on how somebody stores files is left out:** a folder's size, how many links it has and when it was written, and how
//! many blocks a file takes. So are the parts of a second, and extended attributes. So is what isn't the image's: `/dev`, `/proc` and
//! `/sys`, and what Docker and our listener put beside it.
//!
//! `lists FOLDER` begins there and not at the root. `lists ours` goes to what our own image has for every CPU, so not to its programs, and
//! not to the folder with the same empty file some thousand times. It also says whether a folder is there that a layer has taken away.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

/// What Docker adds to an image, or mounts over it: `docker create`, and `docker export` of what it has made. And the folder that this
/// program is in, if the image is somebody else's. While somebody listens to its calls, the listener's socket is there too:
/// `src/listen.rs`.
const NOT_THE_IMAGES: [&[u8]; 10] = [
    b"/.dockerenv",
    b"/carrick",
    b"/dev",
    b"/listener",
    b"/proc",
    b"/sys",
    b"/etc/hostname",
    b"/etc/hosts",
    b"/etc/mtab",
    b"/etc/resolv.conf",
];
const OURS: [&[u8]; 13] = [
    b"empty",
    b"first_lines",
    b"greeting",
    b"links",
    b"names",
    b"nobody_is_here",
    b"page",
    b"pages",
    b"private",
    b"runs_as_its_owner",
    b"same",
    b"somebodys",
    b"tree",
];
/// The names of every folder from the root to the one where it is. Real images have less than a tenth of this.
const NAMES: usize = 8 << 20;
static mut MEMORY: Memory<NAMES> = Memory([0; NAMES]);
static mut BYTES: Memory<{ 64 * PAGE }> = Memory([0; 64 * PAGE]);
/// For what is read. Nobody keeps it while somebody else could want it.
fn bytes() -> &'static mut [u8] {
    // SAFETY: this program has one thread, and each caller is done with it before it calls another.
    unsafe { &mut (*(&raw mut BYTES)).0 }
}
/// The program can't go on: more names, or a longer path, than it has room for.
fn full() -> ! {
    title(b"there is no room left");
    exit(3)
}

/// A line that gets longer.
struct Line {
    text: [u8; 9000],
    len: usize,
}
impl Line {
    fn add(&mut self, bytes: &[u8]) {
        let Some(room) = self.text.get_mut(self.len..self.len + bytes.len()) else {
            full()
        };
        room.copy_from_slice(bytes);
        self.len += bytes.len();
    }
    /// A name as one can print it: what is no plain letter becomes `\xNN`.
    fn add_name(&mut self, name: &[u8]) {
        const DIGITS: [u8; 16] = *b"0123456789abcdef";
        for &byte in name {
            if byte.is_ascii_graphic() && byte != b'\\' {
                self.add(&[byte])
            } else {
                let [high, low] = [byte >> 4, byte & 15].map(|half| DIGITS[half as usize]);
                self.add(&[b'\\', b'x', high, low])
            }
        }
    }
    fn add_number(&mut self, number: u64, base: u64) {
        let mut digits = [0; 22];
        let mut at = digits.len();
        let mut rest = number;
        loop {
            at -= 1;
            digits[at] = b"0123456789abcdef"[(rest % base) as usize];
            rest /= base;
            if rest == 0 {
                break;
            }
        }
        self.add(&digits[at..]);
    }
    fn say(&mut self) {
        self.add(b"\n");
        let mut at = 0;
        while at < self.len {
            let rest = &self.text[at..self.len];
            at += must(call(WRITE, [1, rest.as_ptr() as u64, rest.len() as u64])) as usize;
        }
    }
}

/// A sum of all that is in a file: FNV-1a, http://www.isthe.com/chongo/tech/comp/fnv. It finds what is wrong, and hides nothing from
/// somebody who wants to.
fn sum_of(path: &CStr, size: i64) -> u64 {
    let file = must(open(path, 0));
    let (mut sum, mut count) = (0xcbf2_9ce4_8422_2325u64, 0);
    loop {
        let bytes = bytes();
        let len = must(call(
            READ,
            [file, bytes.as_mut_ptr() as u64, bytes.len() as u64],
        )) as usize;
        if len == 0 {
            break;
        }
        for byte in &bytes[..len] {
            sum = (sum ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3);
        }
        count += len as i64;
    }
    must(call(CLOSE, [file]));
    if count != size {
        title(b"the next file has more or fewer bytes than its size says");
    }
    sum
}

/// A path that gets longer and shorter. Behind it there is always a zero.
struct Path {
    text: [u8; 4097],
    len: usize,
}
impl Path {
    fn text(&self) -> &CStr {
        match CStr::from_bytes_until_nul(if self.len == 0 { b"/\0" } else { &self.text }) {
            Ok(path) => path,
            Err(_) => full(),
        }
    }
    /// With a slash before it.
    fn add(&mut self, name: &[u8]) {
        let end = self.len + 1 + name.len();
        if end >= self.text.len() {
            full()
        }
        self.text[self.len] = b'/';
        self.text[self.len + 1..end].copy_from_slice(name);
        self.text[end] = 0;
        self.len = end;
    }
    fn cut(&mut self, len: usize) {
        self.text[len] = 0;
        self.len = len;
    }
}

/// The names in an open folder, one after the other in `names`, each with a zero. How many bytes they take, and how many there are.
fn read_names(folder: u64, names: &mut [u8]) -> (usize, usize) {
    let (mut end, mut count) = (0, 0);
    loop {
        let bytes = bytes();
        let got = must(call(
            GETDENTS64,
            [folder, bytes.as_mut_ptr() as u64, bytes.len() as u64],
        )) as usize;
        if got == 0 {
            return (end, count);
        }
        let mut at = 0;
        while at < got {
            // getdents64(2): two numbers of 8 bytes, the entry's length, its kind, and its name.
            let len = u16::from_le_bytes([bytes[at + 16], bytes[at + 17]]) as usize;
            let name = &bytes[at + 19..at + len];
            let name = &name[..name.iter().take_while(|byte| **byte != 0).count()];
            if name != b"." && name != b".." {
                let Some(room) = names.get_mut(end..end + name.len() + 1) else {
                    full()
                };
                room[..name.len()].copy_from_slice(name);
                room[name.len()] = 0;
                end += name.len() + 1;
                count += 1;
            }
            at += len;
        }
    }
}

/// statx(2), as far as this program looks: nothing that `newfstatat` doesn't say too. Slice 3 has both, and they must agree.
fn what_is(path: &CStr) -> Stat {
    const STATX: u64 = number(332, 291);
    const BASIC: u64 = 0x7ff;
    let stat = match Stat::of(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(error) => {
            must(error);
            exit(1)
        }
    };
    // `stx_mask`, `stx_blksize`, `stx_attributes` (2), `stx_nlink`, `stx_uid`, `stx_gid`, `stx_mode`, `stx_ino` (2), `stx_size` (2).
    let mut new = [0u32; 64];
    let args = [
        AT_FDCWD,
        path.as_ptr() as u64,
        AT_SYMLINK_NOFOLLOW,
        BASIC,
        new.as_mut_ptr() as u64,
    ];
    must(call(STATX, args));
    let wide = |at: usize| u64::from(new[at]) | u64::from(new[at + 1]) << 32;
    let same = (u64::from(new[4]), new[5], new[6])
        == (u64::from(stat.links as u32), stat.user, stat.group)
        && (new[7] & 0xffff, wide(8), wide(10)) == (stat.mode, stat.inode, stat.size as u64);
    if !same {
        title(b"statx says something else of the next one");
    }
    stat
}
fn say_it(path: &Path, line: &mut Line) -> Stat {
    let stat = what_is(path.text());
    line.len = 0;
    line.add_name(path.text().to_bytes());
    line.add(match stat.kind() {
        4 => b" folder",
        8 => b" file",
        10 => b" link",
        2 => b" device",
        6 => b" disk",
        1 => b" pipe",
        _ => b" something",
    });
    for (words, number, base) in [
        (&b" rights "[..], (stat.mode & 0o7777).into(), 8),
        (b" user ", stat.user.into(), 10),
        (b" group ", stat.group.into(), 10),
    ] {
        line.add(words);
        line.add_number(number, base);
    }
    if stat.kind() == 4 {
        line.say();
        return stat;
    }
    for (words, number, base) in [
        (&b" names "[..], stat.links as u64, 10),
        (b" size ", stat.size as u64, 10),
        (b" written ", stat.written[0] as u64, 10),
    ] {
        line.add(words);
        line.add_number(number, base);
    }
    match stat.kind() {
        8 => {
            line.add(b" sum ");
            line.add_number(sum_of(path.text(), stat.size), 16)
        }
        10 => {
            let bytes = bytes();
            let args = [
                AT_FDCWD,
                path.text().as_ptr() as u64,
                bytes.as_mut_ptr() as u64,
                bytes.len() as u64,
            ];
            let len = must(call(READLINKAT, args)) as usize;
            line.add(b" to ");
            line.add_name(&bytes[..len])
        }
        _ => {}
    }
    line.say();
    stat
}
/// A folder and all that is in it. The names of the folders above it are kept, and `names` is what is left.
fn walk(path: &mut Path, names: &mut [u8], line: &mut Line, count: &mut i64) {
    let folder = must(open(path.text(), O_DIRECTORY | O_NOFOLLOW));
    let (end, all) = read_names(folder, names);
    must(call(CLOSE, [folder]));
    let (its, rest) = names.split_at_mut(end);
    let its = &*its;
    let len = path.len;
    let mut before: &[u8] = b"";
    for _ in 0..all {
        // The smallest of those behind the last one. No name is there twice.
        let behind = its.split(|byte| *byte == 0).filter(|name| *name > before);
        let Some(name) = behind.min() else {
            title(b"a name is there twice in the last folder");
            exit(4)
        };
        before = name;
        path.add(name);
        if !NOT_THE_IMAGES.contains(&&path.text[..path.len]) {
            *count += 1;
            if say_it(path, line).kind() == 4 {
                walk(path, rest, line, count)
            }
        }
        path.cut(len);
    }
}

fn main(start: Start) {
    let mut path = Path {
        text: [0; 4097],
        len: 0,
    };
    let mut line = Line {
        text: [0; 9000],
        len: 0,
    };
    // SAFETY: this program has one thread, and nobody else asks for it.
    let names = unsafe { &mut (*(&raw mut MEMORY)).0 };
    let mut count = 0;
    let mut begin = |name: &[u8]| {
        if !name.is_empty() {
            path.add(name)
        }
        count += 1;
        if say_it(&path, &mut line).kind() == 4 {
            walk(&mut path, names, &mut line, &mut count)
        }
        path.cut(0)
    };
    match start.part {
        b"" => begin(b""),
        b"ours" => {
            OURS.iter().for_each(|name| begin(name));
            let gone = Stat::of(AT_FDCWD, c"/gone", AT_SYMLINK_NOFOLLOW);
            say(b"/gone ", gone.map_or_else(|error| error, |_| 1));
        }
        folder => begin(&folder[1..]),
    }
    say(b"so many things ", count);
}

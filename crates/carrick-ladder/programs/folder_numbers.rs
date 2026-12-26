#![no_std]
#![no_main]

//! getdents64(2): what a folder says of its files beside their names. Each has a number, which should be the file's own, a kind, and where
//! the next one begins. `find` and `ls -i` believe that.
//!
//! It asks about `/` and `/dev`, and only about files that everybody has there. In which order they come is for the file system.

use core::ffi::CStr;

mod shared;
use shared::*;

const GETDENTS64: u64 = number(217, 61);
const LSEEK: u64 = number(8, 62);
const HERE: u64 = -100i64 as u64;
const NOT_THE_LINK: u64 = 0x100;

const ROOM: usize = 4 * PAGE;
static mut LIST: Memory<ROOM> = Memory([0; ROOM]);

struct Folder(u64);
/// `struct linux_dirent64`, and its name with the zero at its end.
struct Entry<'a> {
    number: u64,
    next: u64,
    kind: u8,
    name: &'a [u8],
}
impl Folder {
    #[track_caller]
    fn open(path: &CStr) -> Folder {
        Folder(must(call(OPENAT, [HERE, path.as_ptr() as u64, 0])))
    }
    fn get(&self, room: usize) -> i64 {
        call(GETDENTS64, [self.0, &raw mut LIST as u64, room as u64])
    }
    #[track_caller]
    fn goes_to(&self, place: u64) {
        must(call(LSEEK, [self.0, place, 0]));
    }
    /// All of its entries, from here on.
    #[track_caller]
    fn each(&self, mut does: impl FnMut(usize, Entry)) {
        let mut count = 0;
        loop {
            let len = must(self.get(ROOM)) as usize;
            if len == 0 {
                break;
            }
            // SAFETY: the kernel has written so many bytes there, and nobody else does before the next round.
            let mut rest = unsafe { &(&*(&raw const LIST)).0[..len] };
            while let [
                n0,
                n1,
                n2,
                n3,
                n4,
                n5,
                n6,
                n7,
                o0,
                o1,
                o2,
                o3,
                o4,
                o5,
                o6,
                o7,
                l0,
                l1,
                kind,
                ..,
            ] = *rest
            {
                let len = usize::from(u16::from_le_bytes([l0, l1]));
                let name = &rest[19..len];
                let end = name
                    .iter()
                    .position(|byte| *byte == 0)
                    .map_or(name.len(), |place| place + 1);
                does(
                    count,
                    Entry {
                        number: u64::from_le_bytes([n0, n1, n2, n3, n4, n5, n6, n7]),
                        next: u64::from_le_bytes([o0, o1, o2, o3, o4, o5, o6, o7]),
                        kind,
                        name: &name[..end],
                    },
                );
                count += 1;
                rest = &rest[len..];
            }
        }
    }
    /// So often this name is there, and what the last one says.
    #[track_caller]
    fn find(&self, name: &CStr) -> (i64, u64, u8) {
        self.goes_to(0);
        let mut found = (0, 0, 0);
        self.each(|_, entry| {
            if entry.name == name.to_bytes_with_nul() {
                found = (found.0 + 1, entry.number, entry.kind)
            }
        });
        found
    }
}
/// The number that `newfstatat` says of this file. It's the second one there, on each CPU.
#[track_caller]
fn number_of(folder: &Folder, name: &CStr) -> u64 {
    let mut stat = [0u64; 18];
    must(call(
        NEWFSTATAT,
        [
            folder.0,
            name.as_ptr() as u64,
            stat.as_mut_ptr() as u64,
            NOT_THE_LINK,
        ],
    ));
    stat[1]
}

fn main(start: Start) {
    // SAFETY: it begins with `/`, so there is one more behind that, or the zero.
    let program = unsafe { CStr::from_ptr(start.path.as_ptr().add(1)) };
    for (words, path, names) in [
        (
            &b"/"[..],
            c"/",
            &[(&b"  this program "[..], program), (b"  . ", c".")][..],
        ),
        (b"/dev", c"/dev", &[(b"  null ", c"null"), (b"  . ", c".")]),
    ] {
        title(words);
        let folder = Folder::open(path);
        for (words, name) in names {
            let (count, number, kind) = folder.find(name);
            say(words, count);
            say(
                b"    its number is the file's ",
                (number == number_of(&folder, name)).into(),
            );
            say(b"    its kind ", kind.into());
        }

        title(b"  from each entry's place on, the next one comes");
        let (mut names, mut places) = ([[0u8; 32]; 64], [0u64; 64]);
        let (mut all, mut last) = (0, 0);
        folder.goes_to(0);
        folder.each(|count, entry| {
            if count < 64 {
                let len = entry.name.len().min(32);
                names[count][..len].copy_from_slice(&entry.name[..len]);
                places[count] = entry.next;
            }
            all = count + 1;
            last = entry.next;
        });
        let mut fine = 0;
        for one in 1..all.min(64) {
            folder.goes_to(places[one - 1]);
            folder.each(|count, entry| {
                let len = entry.name.len().min(32);
                fine += usize::from(count == 0 && names[one][..len] == entry.name[..len]);
            });
        }
        say(b"    always ", (fine + 1 == all.min(64)).into());
        folder.goes_to(last);
        say(
            b"    from the last one's on, nothing comes ",
            folder.get(ROOM),
        );
        folder.goes_to(0);
        say(b"  too little room for one ", folder.get(16));
        say(b"    and then the first one comes still ", {
            let mut same = false;
            folder.each(|count, entry| {
                same |= count == 0
                    && names[0][..entry.name.len().min(32)]
                        == entry.name[..entry.name.len().min(32)]
            });
            same.into()
        });
    }
    title(b"no folder");
    let null = Folder::open(c"/dev/null");
    say(b"  the null device ", null.get(ROOM));
    say(b"  nothing that is open ", Folder(99).get(ROOM));
}

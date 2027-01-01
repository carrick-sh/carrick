//! memfd file/mapping coherence probe: a memfd is one inode, and every view
//! of it — read/pread/pwrite on any fd, every `MAP_SHARED` mapping in every
//! process that inherited one, and the map-time snapshot of a `MAP_PRIVATE`
//! mapping — must observe the same bytes.
//!
//! Covers:
//! 1. A store through a `MAP_SHARED` mapping is visible to `pread` on the fd,
//!    on a `dup` of the fd, and through a second `MAP_SHARED` mapping.
//! 2. A `pwrite` on the fd is visible through an existing `MAP_SHARED` mapping.
//! 3. A forked child's store through the inherited mapping and its `pwrite`
//!    are both visible to the parent after `waitpid`.
//! 4. `MAP_PRIVATE` sees the file's contents at map time, keeps its own
//!    copy-on-write bytes out of the file, and a dirtied page ignores a later
//!    file write. (Whether a CLEAN private page tracks a later file write is
//!    `mmapprivatefiletrack`'s question.)
//! 5. Stores persist past `msync`, `munmap`, and closing the last fd while a
//!    mapping is still live.
//!
//! Deterministic: prints booleans only via `report!`; the one fork is
//! bounded by `waitpid` plus an alarm.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

const BOTH: i32 = libc::PROT_READ | libc::PROT_WRITE;

fn main() {
    let (page, len) = (page(), 4 * page());
    let name = c"coherence".as_ptr();
    let file = must(unsafe { libc::syscall(libc::SYS_memfd_create, name, 0) }) as i32;
    cut(file, len);
    let second = must(unsafe { libc::dup(file) });
    let [a, b] = [(); 2].map(|()| map(file, 0, len, BOTH, libc::MAP_SHARED));
    let get = |map: *mut u8, at: usize| unsafe { map.add(at).read_volatile() };
    let put = |map: *mut u8, at: usize, byte: u8| unsafe { map.add(at).write_volatile(byte) };
    let has = |file: i32, at: usize| read_at(file, 1, at)[0];
    println!("zeros={}", get(a, 0) == 0 && has(file, page + 7) == 0);

    // One file, whoever looks at it: both numbers, both mappings.
    put(a, 0, 0x5a);
    put(a, page + 7, 0x6b);
    println!("store_in_file={:x?}", [has(file, 0), has(second, page + 7)]);
    println!("store_in_second_map={:x?}", [get(b, 0), get(b, page + 7)]);
    write_at(file, &[0x3c], 2 * page + 100);
    write_at(second, &[0x4d], 3 * page + 1);
    let seen = [get(a, 2 * page + 100), get(b, 3 * page + 1)];
    println!("write_in_maps={seen:x?}");

    // And a child.
    let child = in_a_child(|| {
        put(a, 200, 0x99);
        write_at(file, &[0x88], 300);
        0
    });
    println!("child={}", how(child));
    println!("its_store={:x?}", [get(a, 200), has(file, 200)]);
    println!("its_write={:x?}", [get(b, 300), has(file, 300)]);

    // A page that one has written to is one's own.
    let own = map(file, 0, len, BOTH, libc::MAP_PRIVATE);
    println!("private_sees={:x?}", [get(own, 0), get(own, page + 7)]);
    put(own, 0, 0x22);
    write_at(file, &[0x33], 1);
    println!("private_has={:x?}", [get(own, 0), get(own, 1)]);
    println!("others_have={:x?}", [get(a, 0), get(a, 1), has(file, 0)]);
    unmap(own, len);

    // The file lives as long as somebody has mapped it.
    must(unsafe { libc::msync(a.cast(), len, libc::MS_SYNC) });
    unmap(b, len);
    close(file);
    close(second);
    put(a, page, 0x77);
    let still = [0, 200, 300, page].map(|at| get(a, at));
    println!("after_the_last_close={still:x?}");
    unmap(a, len);
}

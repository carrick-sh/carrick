//! Memory-management probe. Exercises mmap/mprotect/munmap/mremap/brk/sbrk/
//! madvise/mlock/munlock/msync syscalls and prints one labelled line per
//! observation. The conformance harness runs this identical static binary
//! under carrick and real Linux and diffs line by line — a divergent line
//! names the exact failing syscall.
//!
//! Deterministic only: never print addresses or sizes that vary. Print
//! booleans, read-back contents, rc, or errno. Each fallible call yields
//! `=ERR:<errno>` on failure.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let page = page();
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let own = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
    unsafe {
        let there = map(-1, 0, page, both, own);
        println!(
            "zeros={}",
            core::slice::from_raw_parts(there, page) == vec![0; page]
        );
        there.write_bytes(7, page);
        println!("written={}", there.add(page - 1).read_volatile());
        must(libc::mprotect(there.cast(), page, libc::PROT_READ));
        println!("still_there={}", there.read_volatile());
        must(libc::madvise(there.cast(), page, libc::MADV_DONTNEED));
        println!("after_dontneed={}", there.read_volatile());
        unmap(there, page);

        let there = map(-1, 0, page, both, own);
        there.write_volatile(0x5a);
        let larger = libc::mremap(there.cast(), page, 2 * page, libc::MREMAP_MAYMOVE);
        assert_ne!(larger, libc::MAP_FAILED, "mremap: errno {}", errno());
        let larger = larger.cast::<u8>();
        println!(
            "mremap={:#x} {}",
            larger.read_volatile(),
            larger.add(page).read_volatile()
        );
        unmap(larger, 2 * page);

        // An error would be a small number below 0.
        println!("brk={}", libc::sbrk(0) as isize > page as isize);

        let there = map(-1, 0, page, both, own);
        println!("mlock={}", refused(libc::mlock(there.cast(), page)));
        println!("munlock={}", refused(libc::munlock(there.cast(), page)));
        println!(
            "munlock_again={}",
            refused(libc::munlock(there.cast(), page))
        );
        unmap(there, page);
        println!(
            "mlock_nothing_enomem={}",
            refused(libc::mlock(there.cast(), page)) == libc::ENOMEM
        );

        let path = at("mem_msync");
        let file = new(&path);
        cut(file, page);
        let there = map(file, 0, page, both, libc::MAP_SHARED);
        there.write_volatile(0x42);
        println!(
            "msync={}",
            refused(libc::msync(there.cast(), page, libc::MS_SYNC))
        );
        println!("file={:?}", read_at(file, 1, 0));
        unmap(there, page);
        close(file);
        remove(&path);
    }
}

//! MAP_SHARED file writeback across fork.
//!
//! `forkshared` proves mmap-to-mmap visibility across a process tree. This probe
//! additionally reads the backing file after parent and child writes, pinning the
//! file-page-cache side of the contract that x86 backends emulate with either a
//! real host MAP_SHARED alias (KVM/HVF) or explicit file flush/refresh hooks
//! (bhyve).

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

const PARENT: u64 = 0x1111_2222_3333_4444;
const CHILD: u64 = 0x5555_6666_7777_8888;
const LATER: u64 = 0x9999_aaaa_bbbb_cccc;

fn main() {
    let path = at("mmapfileforkwriteback_probe");
    let file = new(&path);
    cut(file, page());
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(file, 0, page(), both, libc::MAP_SHARED);
    let words = unsafe { &*there.cast::<[AtomicU64; 4]>() };
    let in_the_file = |nth: usize, word: u64| read_at(file, 8, nth * 8) == word.to_ne_bytes();
    words[0].store(PARENT, SeqCst);
    let child = in_a_child(|| {
        let sees = words[0].load(SeqCst) == PARENT && in_the_file(0, PARENT);
        words[1].store(CHILD, SeqCst);
        if sees { 0 } else { 1 }
    });
    println!("child={}", how(child));
    println!("parent_saw_child_map={}", words[1].load(SeqCst) == CHILD);
    println!("file_saw_child_write={}", in_the_file(1, CHILD));
    words[2].store(LATER, SeqCst);
    println!("file_saw_parent_post={}", in_the_file(2, LATER));
    // And the other way: what is written into the file is in the memory.
    write_at(file, &CHILD.to_ne_bytes(), 24);
    println!("map_saw_write={}", words[3].load(SeqCst) == CHILD);
    unmap(there, page());
    close(file);
    remove(&path);
}

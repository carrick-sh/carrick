//! MAP_SHARED fork-coherence reducer for the LTP `tst_run_tcases` segfault.
//!
//! That fault traces to LTP's results/checkpoint page — a MAP_SHARED file
//! mapping carrick backs at the 0x90_0000_0000 shared aperture — being
//! INCOHERENT across fork: the library reads the test child's results and gets
//! garbage (a node value of 17), corrupting a list it walks. The real shape is
//! a 3-level fork (library → runner → test) where the shared page is created in
//! the middle process and writes flow in BOTH directions.
//!
//! This probe reproduces exactly that: a MAP_SHARED page seeded by the parent,
//! a child and grandchild that each read the ancestors' writes and add their
//! own, then the ancestors read the descendants' writes back. Every visibility
//! check is a deterministic boolean. On real Linux all are `true` (host
//! MAP_SHARED is fully fork-coherent). A `false` under carrick pinpoints the
//! direction/level whose stage-2 mapping of the 0x90 window went stale.
//!
//! Run with `--fs host` (the shared aperture only engages for a real host file
//! → host MAP_SHARED; `--fs memory` falls back to a private snapshot).

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

const A: u64 = 0xAAAA_0000_0000_0001;
const B: u64 = 0xBBBB_0000_0000_0002;
const C: u64 = 0xCCCC_0000_0000_0003;

fn main() {
    let path = at("carrick_forkshared_ipc");
    let file = new(&path);
    cut(file, page());
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(file, 0, page(), both, libc::MAP_SHARED);
    let words = unsafe { &*there.cast::<[AtomicU64; 3]>() };
    // The parent, its child and the child's own child each write one, and look for those of the others. Each ends before the next one looks.
    words[0].store(A, SeqCst);
    let child = in_a_child(|| {
        let sees_the_parent = words[0].load(SeqCst) == A;
        words[1].store(B, SeqCst);
        let grandchild = in_a_child(|| {
            let sees = words[0].load(SeqCst) == A && words[1].load(SeqCst) == B;
            words[2].store(C, SeqCst);
            if sees { 0 } else { 1 }
        });
        assert_eq!(how(grandchild), "exit:0", "the grandchild misses one");
        let sees_the_grandchild = words[2].load(SeqCst) == C;
        if sees_the_parent && sees_the_grandchild {
            0
        } else {
            1
        }
    });
    println!("child={}", how(child));
    println!("parent_sees_child_write={}", words[1].load(SeqCst) == B);
    println!(
        "parent_sees_grandchild_write={}",
        words[2].load(SeqCst) == C
    );
    println!("file_has_it={}", read_at(file, 8, 16) == C.to_ne_bytes());
    unmap(there, page());
    close(file);
    remove(&path);
}

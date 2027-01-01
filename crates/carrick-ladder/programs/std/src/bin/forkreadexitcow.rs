//! A forked child's first write into an inherited page must not deadlock
//! against a sibling's exit. This is LTP `fork07`'s shape: the parent fills a
//! file, then forks a hundred children in a row; each child `read`s ONE byte
//! through the inherited (shared-offset) descriptor into a stack buffer and
//! `_exit`s with what it saw.
//!
//! The page holding that buffer (a static the child otherwise never touches)
//! was written by the parent before the fork, so it is copy-on-write in every
//! child and the `read` is the child's first store into it: the kernel
//! materialises the child's private copy in the middle of servicing
//! `read(2)`, while the previous child is retiring —
//! closing its copy of the same open file description — under the process
//! exit path. Linux orders the file-table teardown of an exiting task before
//! anything that could exclude a sibling's page fault, so the two never wait
//! on each other. A runtime that takes a process-wide retirement lock and
//! THEN closes the exiting task's descriptors, while a sibling holds the
//! description lock and waits for the same retirement lock to copy its page,
//! wedges both — `ltp-fork07` hung deterministically at its ninth child.
//!
//! Output (deterministic): the byte each child returned via its exit status,
//! reaped in fork order, and the shared file offset afterwards — every child
//! consumed exactly one byte through the one description.

#[path = "../slice6/mod.rs"]
mod slice6;

use conformance_probes::{Child, must};
use slice6::{at, close, how, new, remove, write};

const CHILDREN: usize = 100;
const FILL: u8 = b'a';
/// Two pages, so the byte in the middle is on one that nothing else uses. The child's `read` is the first that writes there.
static mut BYTES: [u8; 8192] = [0; 8192];

fn main() {
    let path = at("forkreadexitcow");
    let file = new(&path);
    write(file, &[FILL; CHILDREN]);
    let place = |to, whence| unsafe { must(libc::lseek(file, to, whence)) };
    place(0, libc::SEEK_SET);
    let slot = unsafe { (&raw mut BYTES).cast::<u8>().add(4096) };
    let children: Vec<_> = (0..CHILDREN)
        .map(|_| unsafe {
            // Before each fork, so that the page is shared with that child.
            slot.write_volatile(0);
            let child = libc::fork();
            if child == 0 {
                let done = libc::read(file, slot.cast(), 1);
                libc::_exit(if done == 1 {
                    slot.read_volatile().into()
                } else {
                    0xff
                })
            }
            Child::of(child)
        })
        .collect();
    for (nth, child) in children.into_iter().enumerate() {
        println!("child={nth} {}", how(unsafe { child.ended() }));
    }
    println!("parents_byte={}", unsafe { slot.read_volatile() });
    println!("offset={}", place(0, libc::SEEK_CUR));
    close(file);
    remove(&path);
}

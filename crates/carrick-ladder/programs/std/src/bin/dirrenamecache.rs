//! Directory-rename coherence for carrick's kernel directory cache.
//!
//! carrick resolves a guest path by holding an open host dirfd per directory
//! and issuing ONE `*at` call against it, instead of re-resolving every
//! component on every call. A dirfd names an INODE, not a path, so renaming
//! the directory makes a cached entry silently follow it — and identity
//! revalidation cannot notice, because the inode, ctime and size are all
//! unchanged at the new location.
//!
//! The sharp case is rename-then-recreate: move `d` to `moved`, then make a
//! FRESH EMPTY `d`. A stale cache would resolve `d` to the moved inode and
//! report the old child as still present, which no correct kernel does. The
//! earlier assertions are the ordinary shape of the same bug.
//!
//! Every observation is a boolean about presence or errno, so the output is
//! line-exact on any machine.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let [d, leaf, moved, moved_leaf] =
        ["drc_d", "drc_d/leaf", "drc_moved", "drc_moved/leaf"].map(at);
    make_folder(&d);
    let file = new(&leaf);
    write(file, b"A");
    close(file);
    // Whoever remembers names knows this one now.
    let before = stat(&leaf).expect("stat");
    rename(&d, &moved);

    let enoent = Some(libc::ENOENT);
    println!("old_path_gone={}", stat(&leaf).err() == enoent);
    println!(
        "new_path_same={}",
        same(&before, &stat(&moved_leaf).expect("stat"))
    );
    println!("content_followed={}", all_of(&moved_leaf) == b"A");
    let opens = refused(unsafe { libc::open(leaf.as_ptr(), libc::O_RDONLY) });
    println!("old_open_enoent={}", Some(opens) == enoent);

    // A new one under the old name is empty.
    make_folder(&d);
    println!("recreated_dir_is_empty={}", stat(&leaf).err() == enoent);
    println!("recreated_names={}", names_in(&d).len());
    println!("recreated_dir_itself_exists={}", stat(&d).is_ok());
    remove_folder(&d);
    remove(&moved_leaf);
    remove_folder(&moved);
}

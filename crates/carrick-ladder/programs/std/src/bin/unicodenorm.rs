//! Unicode-normalization filename IDENTITY probe (the byte-exact-name invariant).
//!
//! On Linux a filename is an opaque byte string: two byte sequences that are
//! Unicode-equivalent under NFC/NFD (or NFKC/NFKD) are nonetheless DIFFERENT
//! files. macOS APFS/HFS+ normalize at the VFS boundary, so a `stat`/`open` of
//! the NFD byte sequence resolves the NFC-named inode (and vice-versa) — which
//! would make a guest see the wrong file and break CPython's
//! test_unicode_file_functions::test_normalize (it expects FileNotFoundError
//! when stat/open the differently-normalized name). carrick's `--fs host`
//! backend re-checks the guest-supplied leaf against the parent directory's
//! readdir bytes (`name_matches_on_disk`) so the host's normalizing lookup
//! cannot alias one name onto the other.
//!
//! We use "å": NFC is the 2-byte UTF-8 `C3 A5` (U+00E5), NFD is the 3-byte
//! `61 CC 8A` ('a' + combining ring U+030A). They are canonically equivalent
//! but distinct byte strings.
//!
//! On real Linux every boolean below is `true`. Deterministic: fixed names
//! under /tmp, no inodes/pids/timestamps; cleanup first so it is re-runnable.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::{ffi::CString, os::unix::ffi::OsStrExt};

/// The same letter as one sign, and as an a with a ring over it.
const ONE: &[u8] = b"z_\xc3\xa5";
const TWO: &[u8] = b"z_a\xcc\x8a";

fn main() {
    let folder = at("unicodenorm_probe");
    must(unsafe { libc::mkdir(folder.as_ptr(), 0o755) });
    let path =
        |name: &[u8]| CString::new([folder.as_bytes(), b"/", name].concat()).expect("no zero");
    let (one, two) = (path(ONE), path(TWO));
    close(new(&one));
    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
    println!(
        "one={}",
        must(unsafe { libc::stat(one.as_ptr(), &mut stat) })
    );
    let errors = unsafe {
        [
            refused(libc::stat(two.as_ptr(), &mut stat)),
            refused(libc::lstat(two.as_ptr(), &mut stat)),
            refused(libc::open(two.as_ptr(), libc::O_RDONLY)),
        ]
    };
    println!("two_enoent={}", errors == [libc::ENOENT; 3]);
    // So there is room for both.
    close(new(&two));
    let mut names: Vec<_> = std::fs::read_dir(folder.to_str().expect("a name"))
        .expect("read_dir")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    names.sort();
    println!("names={}", names.len());
    println!(
        "the_same_bytes={}",
        names[0].as_bytes() == TWO && names[1].as_bytes() == ONE
    );
    remove(&one);
    remove(&two);
    must(unsafe { libc::rmdir(folder.as_ptr()) });
}

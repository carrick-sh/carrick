//! Directory / link operations probe. Exercises mkdir/rmdir, nested dir
//! creation, readdir ordering & content, hard/symlinks, directory rename,
//! unlink, and getdents-on-cwd. Prints one labelled line per observation.
//! The conformance harness runs this identical static binary under carrick
//! and real Linux and diffs line by line — a divergent line names the exact
//! failing operation.
//!
//! Deterministic only: no timestamps, pids, addresses, or inode numbers.
//! Directory listings are sorted and comma-joined so ordering never matters.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let base = at("dirops");
    let under = |name: &str| at(&format!("dirops/{name}"));
    let made = |name: &str| close(new(&under(name)));
    let gone = |name: &str| stat(&under(name)).err() == Some(libc::ENOENT);
    make_folder(&base);

    make_folder(&under("d"));
    println!(
        "mkdir={}",
        is(libc::S_IFDIR, &stat(&under("d")).expect("stat"))
    );
    println!("mkdir_links={}", stat(&under("d")).expect("stat").st_nlink);
    make_folder(&under("d/a"));
    println!(
        "with_a_folder_in_it_links={}",
        stat(&under("d")).expect("stat").st_nlink
    );
    for name in ["d/b", "d/c", "d/zzz"] {
        made(name);
    }
    println!("readdir={}", names_in(&under("d")).join(","));

    made("h1");
    let [h1, h2] = ["h1", "h2"].map(under);
    must(unsafe { libc::link(h1.as_ptr(), h2.as_ptr()) });
    let [one, other] = [&h1, &h2].map(|path| stat(path).expect("stat"));
    println!(
        "hardlink_same={} links={}",
        same(&one, &other),
        one.st_nlink
    );
    let error = refused(unsafe { libc::link(h1.as_ptr(), h2.as_ptr()) });
    println!("hardlink_again_eexist={}", error == libc::EEXIST);
    remove(&h1);
    println!("links_after_unlink={}", stat(&h2).expect("stat").st_nlink);

    let link = under("link");
    symlink(c"d", &link);
    let mut to = [0u8; 9];
    let len = must(unsafe { libc::readlink(link.as_ptr(), to.as_mut_ptr().cast(), to.len()) });
    println!("readlink={}", String::from_utf8_lossy(&to[..len as usize]));
    println!(
        "link_stat_folder={}",
        is(libc::S_IFDIR, &stat(&link).expect("stat"))
    );
    println!(
        "link_lstat_link={}",
        is(libc::S_IFLNK, &lstat(&link).expect("lstat"))
    );

    rename(&under("d"), &under("e"));
    println!("rename_source_gone={}", gone("d"));
    println!("rename_what_is_in_it={}", names_in(&under("e")).join(","));
    println!("link_leads_nowhere={}", gone("link"));

    let e = under("e");
    let error = refused(unsafe { libc::rmdir(e.as_ptr()) });
    println!("rmdir_notempty={}", error == libc::ENOTEMPTY);
    must(unsafe { libc::chdir(e.as_ptr()) });
    println!("dot={}", names_in(&c".".to_owned()).join(","));
    for name in ["e/b", "e/c", "e/zzz", "link", "h2"] {
        remove(&under(name));
    }
    remove_folder(&under("e/a"));
    remove_folder(&e);
    println!("rmdir_gone={}", gone("e"));
    remove_folder(&base);
}

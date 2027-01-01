//! Conformance probe for namei path resolution and escape prevention.
//!
//! Exercises:
//! 1. `..` chains (parent traversal, deep traversal, root clamping, non-existent parent)
//! 2. Absolute symlinks (resolution, O_NOFOLLOW behavior)
//! 3. Swapped / multi-hop symlinks and loops (ELOOP propagation)
//! 4. Relative symlinks escaping via `..`
//! 5. Directory symlink traversal
//! 6. O_CREAT | O_EXCL on existing symlink
//!
//! Prints deterministic output: boolean samestat (st_dev/st_ino agreement) and
//! raw errno numbers so the test diffs cleanly against Linux oracle.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let under = |name: &str| at(&format!("namei{name}"));
    let folders = ["", "/sub", "/sub/deep"].map(under);
    folders.iter().for_each(make_folder);
    let files = ["/target", "/sub/deep/nested"].map(under);
    files.iter().for_each(|file| close(new(file)));
    let target = files[0].clone();
    let links = [
        ("/sub/dotdot", c"../target"),
        ("/sub/abs", &*target),
        ("/sub/loop_a", c"loop_b"),
        ("/sub/loop_b", c"loop_a"),
        ("/sub/hop_a", c"hop_b"),
        ("/sub/hop_b", c"../target"),
        ("/to_sub", c"sub"),
    ];
    links
        .iter()
        .for_each(|(name, to)| symlink(to, &under(name)));

    let [the_target, the_nested] = [0, 1].map(|n| stat(&files[n]).expect("stat"));
    let whose = |name: &str, path: &std::ffi::CStr| match stat(path) {
        Ok(stat) if same(&stat, &the_target) => println!("{name}=target"),
        Ok(stat) if same(&stat, &the_nested) => println!("{name}=nested"),
        Ok(_) => println!("{name}=another"),
        Err(error) => println!("{name}=errno {error}"),
    };
    for name in [
        "/sub/../target",
        "/sub/deep/../../target",
        "/none/../target",
        "/target/../target",
        "/target/",
        "/target/.",
        "//sub/.//deep/nested",
        "/to_sub/deep/nested",
        "/to_sub/../target",
        "/sub/abs",
        "/sub/abs/",
        "/sub/hop_a",
        "/sub/dotdot",
        "/sub/loop_a",
    ] {
        whose(name, &under(name));
    }
    // More of `..` than there are folders above.
    let round = format!(
        "{}{}",
        under("").to_str().expect("a name"),
        "/..".repeat(20)
    );
    let round = std::ffi::CString::new(round + target.to_str().expect("a name")).expect("no zero");
    whose("by_the_root", &round);

    let abs = under("/sub/abs");
    println!(
        "lstat_link={}",
        is(libc::S_IFLNK, &lstat(&abs).expect("lstat"))
    );
    let opens = |how| refused(unsafe { libc::open(abs.as_ptr(), how, 0o644) });
    println!("nofollow_eloop={}", opens(libc::O_NOFOLLOW) == libc::ELOOP);
    println!(
        "excl_eexist={}",
        opens(libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY) == libc::EEXIST
    );
    // So many links in a row, each to the one before it: 40 are followed, and no more.
    let names: Vec<_> = (0..42).map(|n| under(&format!("/{n}"))).collect();
    let mut to = target.clone();
    for name in &names {
        symlink(&to, name);
        to = name.clone();
    }
    // If somebody changes a link or a folder on the way, Linux can begin the way again and still counts the links that it has passed. So now
    // and then 40 are too many for it. One of many tries gets there, and with 41 none does.
    let gets_there = |n: usize| (0..100).any(|_| stat(&names[n]).is_ok());
    println!("links_40_of_many_tries={}", gets_there(39));
    println!("links_41_of_many_tries={}", gets_there(40));
    whose("links_41", &names[40]);
    names.iter().for_each(remove);
    links.iter().for_each(|(name, _)| remove(&under(name)));
    files.iter().for_each(remove);
    folders.iter().rev().for_each(remove_folder);
}

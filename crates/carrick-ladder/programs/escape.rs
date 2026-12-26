#![no_std]
#![no_main]

//! Tries to leave its root, in every way that path_resolution(7) might allow: with dots, with links that have dots in them, with a link
//! from the root, from an open folder, and from the folder where it is. Each way has to end at the root, and 1 says that it did.
//!
//! `/proc/self/root` and `/proc/self/fd` would be ways too. They come here with `/proc`.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

/// The root, as this program knows it from the beginning.
struct Root(Stat);
impl Root {
    #[track_caller]
    fn new() -> Root {
        match Stat::of(AT_FDCWD, c"/", 0) {
            Ok(stat) => Root(stat),
            Err(error) => {
                must(error);
                exit(1)
            }
        }
    }
    /// 1 if that is the root, 0 if it's something else, and otherwise the error.
    fn is(&self, other: Result<Stat, i64>) -> i64 {
        match other {
            Ok(stat) => ((stat.device, stat.inode) == (self.0.device, self.0.inode)).into(),
            Err(error) => error,
        }
    }
    fn at(&self, from: u64, path: &CStr) -> i64 {
        self.is(Stat::of(from, path, 0))
    }
}

fn main(_: Start) {
    let root = Root::new();
    title(b"dots");
    for (words, path) in [
        (&b"  /.. "[..], c"/.."),
        (b"  /../ ", c"/../"),
        (b"  /../../../../../.. ", c"/../../../../../.."),
        (b"  dots behind a folder ", c"/same/deeper/../../../../.."),
        (b"  dots and slashes ", c"/.././/..//./../"),
        (
            b"  behind a folder that nobody may enter ",
            c"/tree/folder/folder/../../../../..",
        ),
    ] {
        say(words, root.at(AT_FDCWD, path));
    }
    say(
        b"  and down again: a file of ours ",
        opens(open(c"/../../greeting", 0)),
    );
    say(
        b"  and nothing that isn't ours ",
        open(c"/../there is nothing", 0),
    );

    title(b"links");
    for (words, path) in [
        (
            &b"  to dots, more than there are folders "[..],
            c"/links/above",
        ),
        (b"  and dots behind it ", c"/links/above/../.."),
        (b"  to the folder above, and dots ", c"/links/up/.."),
        (b"  to the root ", c"/links/root"),
        (b"  and dots behind it ", c"/links/root/../.."),
        (b"  to a folder, and dots ", c"/links/folder/../.."),
    ] {
        say(words, root.at(AT_FDCWD, path));
    }
    say(
        b"  from the root, to a file of ours ",
        opens(open(c"/links/from_the_root", 0)),
    );
    say(
        b"  from the root and with dots, to a file of ours ",
        opens(open(c"/links/from_above", 0)),
    );

    title(b"from an open folder");
    let folder = must(open(c"/same/deeper", 0));
    let above = must(open(c"/", 0));
    let place = must(open(c"/", O_PATH));
    for (words, from, path) in [
        (&b"  dots "[..], folder, c"../.."),
        (b"  more dots ", folder, c"../../../../.."),
        (b"  dots from the root ", above, c".."),
        (
            b"  dots from the root, which is open only as a path ",
            place,
            c"../..",
        ),
        (b"  a link to dots ", above, c"links/above"),
    ] {
        say(words, root.at(from, path));
    }
    let up = must(open_from(above, c"..", 0));
    let up = must(open_from(up, c"..", O_PATH));
    say(
        b"  what one opens above it, and above that ",
        root.is(Stat::opened(up)),
    );

    title(b"from the folder where it is");
    for (words, path) in [
        (&b"  above the root "[..], c"/.."),
        (b"  and further ", c"../.."),
        (b"  through a link ", c"/links/above"),
        (b"  and further ", c".."),
    ] {
        must(call(CHDIR, [path.as_ptr() as u64]));
        say(words, root.at(AT_FDCWD, c"."));
    }
    let mut name = [0u8; 16];
    say(
        b"  it has a name of two bytes ",
        call(GETCWD, [name.as_mut_ptr() as u64, 16]),
    );
    say(b"  and that is / ", (name[..2] == *b"/\0").into());

    title(b"a child is in the same root");
    let child = fork();
    if child == 0 {
        say(b"  dots ", root.at(AT_FDCWD, c"/../.."));
        say(
            b"  dots from an open folder ",
            root.at(folder, c"../../../.."),
        );
        exit(0)
    }
    ended(child, 0);
}

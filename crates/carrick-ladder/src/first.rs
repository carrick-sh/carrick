//! How Docker finds a container's first program, and what it says if it can't. `tests/native/first.rs` asks it.
//!
//! - **Without a slash, a name is looked for in the folders of `PATH`,** in their order. A folder with that name, a file that nobody may run
//!   and a link that leads nowhere are passed over. If the image names no `PATH`, Docker sets [`PATH`].
//! - **The program hears the name as somebody wrote it,** and `AT_EXECFN` is the path that was found.
//! - **A folder of `PATH` has to begin with a slash.** If the program is found through another one, Docker refuses it.
//! - **With a slash, the path begins at the working folder.** If that isn't there, Docker makes it, also if nobody may write there.
//! - **What can't be started is one of two things.** If nobody finds it, or may run it, there is no container: 127 and 126, as in a shell.
//!   If it's only wrong inside, such as a text or a script without its interpreter, there was one, and it has ended.

use crate::{
    programs::{INTERPRETS, TargetArch},
    yardstick::{Entry, What, file, folder, link, program, runs},
};
use std::io;

/// What a container finds if its image says nothing.
pub const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// What becomes of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Docker {
    /// It has started, and `AT_EXECFN` is this.
    Starts(&'static str),
    /// There is no container, and `docker run` ends with this.
    Ends(u8),
    /// The same with 125, which stands for any trouble that Docker has. So these words are in its reason.
    Refuses(&'static str),
    /// There was a container, and it has ended at once: with 1 in Docker 26, and with 255 in newer ones.
    Fails,
}
use Docker::{Ends, Fails, Refuses, Starts};
const FROM_HERE: &str = "cannot run executable found relative to current directory";
#[derive(Clone, Copy, Debug)]
pub struct First {
    pub command: &'static str,
    /// `docker run` gets these too.
    pub options: &'static [&'static str],
    pub docker: Docker,
}
const fn first(command: &'static str, docker: Docker) -> First {
    First {
        command,
        options: &[],
        docker,
    }
}
const fn with(options: &'static [&'static str], first: First) -> First {
    First { options, ..first }
}
pub const ASKED: &[First] = &[
    first("both", Starts("/usr/bin/both")),
    first("after_a_folder", Starts("/bin/after_a_folder")),
    first("after_one_to_read", Starts("/bin/after_one_to_read")),
    first("after_a_dead_link", Starts("/bin/after_a_dead_link")),
    first("script", Starts("/bin/script")),
    first("only_to_read", Ends(127)),
    first("only_a_folder", Ends(127)),
    first("only_a_dead_link", Ends(127)),
    first("nobody", Ends(127)),
    // It's in the working folder, and in no folder of `PATH`.
    first("interprets", Ends(127)),
    first("", Ends(127)),
    first("text", Fails),
    first("empty", Fails),
    first("bad_script", Fails),
    // With a slash.
    first("bin/both", Starts("bin/both")),
    first("./interprets", Starts("./interprets")),
    first("/nothing", Ends(127)),
    first("/bin/only_to_read", Ends(126)),
    first("/bin", Ends(126)),
    // Another `PATH`.
    with(&["--env=PATH="], first("both", Ends(127))),
    with(
        &["--env=PATH=/nowhere:/bin"],
        first("both", Starts("/bin/both")),
    ),
    with(
        &["--env=PATH=folder"],
        first("in_a_folder", Refuses(FROM_HERE)),
    ),
    with(
        &["--env=PATH=:/bin"],
        first("interprets", Refuses(FROM_HERE)),
    ),
    // The working folder.
    with(
        &["--workdir=/folder"],
        first("./in_a_folder", Starts("./in_a_folder")),
    ),
    with(
        &["--workdir=/not/there"],
        first("../../interprets", Starts("../../interprets")),
    ),
    with(
        &["--workdir=/interprets"],
        first("/interprets", Refuses("not a directory")),
    ),
];

/// Its image: [`INTERPRETS`] in several places, and what is in the way.
pub fn image(arch: TargetArch) -> io::Result<Vec<Entry>> {
    let program = program(&INTERPRETS, arch)?;
    let another = |path: &str| Entry {
        path: path.into(),
        ..program.clone()
    };
    let What::File(bytes) = &program.what else {
        return Err(io::Error::other("a program is a file"));
    };
    let to_read = |path| file(path, bytes.clone());
    Ok(vec![
        program.clone(),
        folder("bin"),
        folder("usr"),
        folder("usr/bin"),
        folder("folder"),
        another("folder/in_a_folder"),
        link("bin/both", "/interprets"),
        link("usr/bin/both", "/interprets"),
        another("bin/after_a_folder"),
        folder("usr/bin/after_a_folder"),
        another("bin/after_one_to_read"),
        to_read("usr/bin/after_one_to_read"),
        another("bin/after_a_dead_link"),
        link("usr/bin/after_a_dead_link", "/nothing"),
        to_read("bin/only_to_read"),
        folder("bin/only_a_folder"),
        link("bin/only_a_dead_link", "/nothing"),
        runs("bin/script", "#!/interprets\n"),
        runs("bin/bad_script", "#!/nothing\n"),
        runs("bin/text", "text\n"),
        runs("bin/empty", ""),
    ])
}

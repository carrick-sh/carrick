//! What Docker makes of layers that change each other in every way that the OCI image specification has, and in some that it leaves open.
//! Whoever unpacks layers can compare: `tests/native/layers.rs` asks Docker itself.
//!
//! **Docker isn't always right.** It unpacks each layer into a folder of its own, where the lower ones can't be seen, and lets the
//! kernel put them together (overlay2, its older store). So it refuses a hard link to a file of a lower layer, which the specification
//! allows, and [`Odd::strange`] says where else it does something that nobody would want.

use crate::yardstick::{Entry, What};
use carrick_linux_abi::{Gid, Mode, Uid};

/// What Docker says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Docker {
    /// All that is there, sorted: `folder/`, `file=its text`, `link>where it leads`, and the rights in brackets if they aren't the usual
    /// ones.
    Shows(&'static str),
    /// It loads no such image. These words are in its reason.
    Refuses(&'static str),
}
/// What somebody puts into a layer.
#[derive(Clone, Copy, Debug)]
pub enum Put {
    Folder,
    /// With other rights than 755.
    Rights(u32),
    File(&'static str),
    Link(&'static str),
    Same(&'static str),
    /// The empty file whose name begins with `.wh.`.
    Mark,
}
use Docker::{Refuses, Shows};
use Put::{File, Folder, Link, Mark, Rights, Same};

/// A layer over [`BELOW`], and what comes of it.
#[derive(Clone, Copy, Debug)]
pub struct Odd {
    pub name: &'static str,
    /// In this order.
    pub layer: &'static [(&'static str, Put)],
    pub docker: Docker,
    /// Why carrick shouldn't do the same.
    pub strange: Option<&'static str>,
}
const fn odd(name: &'static str, layer: &'static [(&'static str, Put)], docker: Docker) -> Odd {
    Odd {
        name,
        layer,
        docker,
        strange: None,
    }
}
const fn strange(why: &'static str, odd: Odd) -> Odd {
    Odd {
        strange: Some(why),
        ..odd
    }
}

/// The lower layer. By itself: `d/ d/deep/(700) d/deep/old=below d/old=below l>d top=below`.
pub const BELOW: &[(&str, Put)] = &[
    ("d", Folder),
    ("d/old", File("below")),
    ("d/deep", Rights(0o700)),
    ("d/deep/old", File("below")),
    ("l", Link("d")),
    ("top", File("below")),
];
pub const ODD: &[Odd] = &[
    odd(
        "nothing",
        &[],
        Shows("d/ d/deep/(700) d/deep/old=below d/old=below l>d top=below"),
    ),
    // What takes the place of what.
    odd(
        "a folder over a folder",
        &[("d", Rights(0o700))],
        Shows("d/(700) d/deep/(700) d/deep/old=below d/old=below l>d top=below"),
    ),
    odd(
        "a file over a folder",
        &[("d", File("new"))],
        Shows("d=new l>d top=below"),
    ),
    odd(
        "a link over a folder",
        &[("d", Link("nowhere"))],
        Shows("d>nowhere l>d top=below"),
    ),
    odd(
        "a folder over a file",
        &[("top", Folder)],
        Shows("d/ d/deep/(700) d/deep/old=below d/old=below l>d top/"),
    ),
    odd(
        "a folder over a link",
        &[("l", Folder)],
        Shows("d/ d/deep/(700) d/deep/old=below d/old=below l/ top=below"),
    ),
    odd(
        "a file over a link",
        &[("l", File("new"))],
        Shows("d/ d/deep/(700) d/deep/old=below d/old=below l=new top=below"),
    ),
    // `.wh.NAME`
    odd(
        "a file goes",
        &[("d/.wh.old", Mark)],
        Shows("d/ d/deep/(700) d/deep/old=below l>d top=below"),
    ),
    odd("a folder goes", &[(".wh.d", Mark)], Shows("l>d top=below")),
    odd(
        "what isn't there goes",
        &[("d/.wh.nobody", Mark)],
        Shows("d/ d/deep/(700) d/deep/old=below d/old=below l>d top=below"),
    ),
    odd(
        "a file goes, and comes again",
        &[("d/.wh.old", Mark), ("d/old", File("new"))],
        Shows("d/ d/deep/(700) d/deep/old=below d/old=new l>d top=below"),
    ),
    strange(
        "the specification says that a mark is only about lower layers, whichever comes first",
        odd(
            "a file comes, and then its mark",
            &[("d/old", File("new")), ("d/.wh.old", Mark)],
            Refuses("file exists"),
        ),
    ),
    strange(
        "the folder of below is gone, so nothing of it can be in the new one",
        odd(
            "a folder goes, and comes again",
            &[(".wh.d", Mark), ("d", Folder), ("d/new", File("new"))],
            Shows("d/ d/deep/(700) d/deep/old=below d/new=new d/old=below l>d top=below"),
        ),
    ),
    strange(
        "as for a file",
        odd(
            "a folder comes, and then its mark",
            &[("d", Folder), ("d/new", File("new")), (".wh.d", Mark)],
            Refuses("file exists"),
        ),
    ),
    // `.wh..wh..opq`
    odd(
        "all goes, and then comes new",
        &[
            ("d", Folder),
            ("d/.wh..wh..opq", Mark),
            ("d/new", File("new")),
        ],
        Shows("d/ d/new=new l>d top=below"),
    ),
    odd(
        "new comes, and all else goes",
        &[
            ("d", Folder),
            ("d/new", File("new")),
            ("d/deep/new", File("new")),
            ("d/.wh..wh..opq", Mark),
        ],
        Shows("d/ d/deep/ d/deep/new=new d/new=new l>d top=below"),
    ),
    odd(
        "all goes, and nobody names the folder",
        &[("d/.wh..wh..opq", Mark)],
        Shows("d/ l>d top=below"),
    ),
    // What is above a name.
    strange(
        "only its owner may enter this folder, and now everybody may, though the layer doesn't say so",
        odd(
            "nobody names a folder of below",
            &[("d/deep/new", File("new"))],
            Shows("d/ d/deep/ d/deep/new=new d/deep/old=below d/old=below l>d top=below"),
        ),
    ),
    odd(
        "nobody names the folders above",
        &[("a/b/new", File("new"))],
        Shows("a/ a/b/ a/b/new=new d/ d/deep/(700) d/deep/old=below d/old=below l>d top=below"),
    ),
    odd(
        "the folder above is a file below",
        &[("top/new", File("new"))],
        Shows("d/ d/deep/(700) d/deep/old=below d/old=below l>d top/ top/new=new"),
    ),
    odd(
        "the folder above is a link below",
        &[("l/new", File("new"))],
        Shows("d/ d/deep/(700) d/deep/old=below d/old=below l/ l/new=new top=below"),
    ),
    strange(
        "nothing by that name was in the link's place, so the link could stay",
        odd(
            "a file goes, and the folder above is a link below",
            &[("l/.wh.old", Mark)],
            Shows("d/ d/deep/(700) d/deep/old=below d/old=below l/ top=below"),
        ),
    ),
    // One more name for a file.
    odd(
        "one more name in the same layer",
        &[("new", File("new")), ("d/same", Same("new"))],
        Shows("d/ d/deep/(700) d/deep/old=below d/old=below d/same=new l>d new=new top=below"),
    ),
    strange(
        "the specification lets a name be for a file of a lower layer",
        odd(
            "one more name for a file below",
            &[("d/same", Same("d/old"))],
            Refuses("no such file or directory"),
        ),
    ),
    strange(
        "the new name is for the mark itself, and so it's gone too",
        odd(
            "a file goes, and gets one more name",
            &[("d/.wh.old", Mark), ("d/same", Same("d/old"))],
            Shows("d/ d/deep/(700) d/deep/old=below l>d top=below"),
        ),
    ),
    odd(
        "one more name for nothing",
        &[("d/same", Same("d/nobody"))],
        Refuses("no such file or directory"),
    ),
    odd(
        "one more name before the file",
        &[("d/same", Same("d/new")), ("d/new", File("new"))],
        Refuses("no such file or directory"),
    ),
    // The names themselves.
    odd(
        "a name comes twice",
        &[("new", File("one")), ("new", File("two"))],
        Refuses("duplicates of file paths not supported"),
    ),
    odd(
        "dots and slashes that say nothing",
        &[("./d/./new", File("new")), ("/slash", File("new"))],
        Shows("d/ d/deep/(700) d/deep/old=below d/new=new d/old=below l>d slash=new top=below"),
    ),
    odd(
        "two dots",
        &[("d/../new", File("new"))],
        Shows("d/ d/deep/(700) d/deep/old=below d/old=below l>d new=new top=below"),
    ),
    strange(
        "nobody means the image's root when they write that",
        odd(
            "two dots at the root",
            &[("../new", File("new"))],
            Shows("d/ d/deep/(700) d/deep/old=below d/old=below l>d new=new top=below"),
        ),
    ),
    odd(
        "through a link that leads out",
        &[("out", Link("../../../tmp")), ("out/new", File("new"))],
        Refuses("no such file or directory"),
    ),
    odd(
        "one more name for a file outside",
        &[("d/same", Same("../../etc/passwd"))],
        Refuses("no such file or directory"),
    ),
];

/// These, as an archive takes them.
pub fn entries(layer: &[(&str, Put)]) -> Vec<Entry> {
    let one = |&(path, put): &(&str, Put)| {
        let (what, mode) = match put {
            Folder => (What::Folder, 0o755),
            Rights(mode) => (What::Folder, mode),
            File(text) => (What::File(text.into()), 0o644),
            Link(to) => (What::Link(to.into()), 0o777),
            Same(first) => (What::Same(first.into()), 0o644),
            Mark => (What::File(Vec::new()), 0o644),
        };
        Entry {
            path: path.into(),
            what,
            mode: Mode(mode),
            owner: (Uid(0), Gid(0)),
        }
    };
    layer.iter().map(one).collect()
}

//! What Docker and carrick make of layers that change each other in every way that the OCI image specification has, and in some that it
//! leaves open. `tests/native/layers.rs` asks both.
//!
//! **Docker's store overlay2 has two ways,** and the kernel decides which one. By itself it unpacks each layer into a folder of its own,
//! where the lower ones can't be seen, and lets the kernel put them together. So it refuses a hard link to a file of a lower layer, for
//! example. But if the kernel was built so that overlays may rename folders (`CONFIG_OVERLAY_FS_REDIRECT_DIR`), Docker unpacks each layer
//! over the lower ones: `Native Overlay Diff` is then false in `docker info`. GitHub's machines are like that. [`Odd::over`] has what
//! differs there. This list says nothing about Docker's other store, the one of containerd.
//!
//! **Each run of the test asks for one way only,** the one of its machine. On GitHub that's the second. The first was last asked on
//! 24 December 2026, by hand: Docker 26.1.5 on Linux 6.12 for x86-64. So no check notices yet if it changes. A machine that is there to ask
//! for one of them says so with `CARRICK_UNPACKS`.
//!
//! **Neither way is always right,** so carrick has one of its own. `docs/linux.md`, "Container images", has it beside the answers of
//! containerd's store, and says what else overlay2 does. [`Odd::strange`] says where carrick's isn't Docker's first way here, and why.
//! Everywhere else it is, also where the folder above a name is a link in a lower layer: a real folder takes the link's place, and nobody
//! follows it.

use crate::yardstick::{Entry, What};
use carrick_linux_abi::{Gid, Mode, Uid};

/// How Docker unpacks a layer here: `native::unpacks` asks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unpacks {
    /// Into a folder of its own.
    Alone,
    /// Over the lower ones.
    Over,
}
impl Unpacks {
    /// `CARRICK_UNPACKS` has it.
    pub fn name(self) -> &'static str {
        match self {
            Unpacks::Alone => "alone",
            Unpacks::Over => "over",
        }
    }
}
/// What comes of the layers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// All that is there, sorted: `folder/`, `file=its text`, `link>where it leads`, and the rights in brackets if they aren't the usual
    /// ones.
    Shows(&'static str),
    /// There is no such image. These words are in the reason.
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
use Outcome::{Refuses, Shows};
use Put::{File, Folder, Link, Mark, Rights, Same};

/// A layer over [`BELOW`], and what comes of it.
#[derive(Clone, Copy, Debug)]
pub struct Odd {
    pub name: &'static str,
    /// In this order.
    pub layer: &'static [(&'static str, Put)],
    pub alone: Outcome,
    pub over: Outcome,
    /// Why carrick doesn't do as [`Unpacks::Alone`] does, and what it does.
    pub strange: Option<(&'static str, Outcome)>,
}
impl Odd {
    pub fn docker(&self, unpacks: Unpacks) -> Outcome {
        match unpacks {
            Unpacks::Alone => self.alone,
            Unpacks::Over => self.over,
        }
    }
    /// If it refuses what Docker refuses too, it does so in its own words.
    pub fn carrick(&self) -> Outcome {
        self.strange.map_or(self.alone, |(_, outcome)| outcome)
    }
}
/// The same in both ways.
const fn odd(name: &'static str, layer: &'static [(&'static str, Put)], docker: Outcome) -> Odd {
    Odd {
        name,
        layer,
        alone: docker,
        over: docker,
        strange: None,
    }
}
/// Whoever unpacks over the lower ones says this instead.
const fn over(says: Outcome, odd: Odd) -> Odd {
    Odd { over: says, ..odd }
}
const fn strange(why: &'static str, carrick: Outcome, odd: Odd) -> Odd {
    Odd {
        strange: Some((why, carrick)),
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
        Shows("d/ d/deep/(700) d/deep/old=below d/old=new l>d top=below"),
        over(
            Shows("d/ d/deep/(700) d/deep/old=below l>d top=below"),
            odd(
                "a file comes, and then its mark",
                &[("d/old", File("new")), ("d/.wh.old", Mark)],
                Refuses("file exists"),
            ),
        ),
    ),
    strange(
        "the folder of below is gone, so nothing of it can be in the new one",
        Shows("d/ d/new=new l>d top=below"),
        over(
            Shows("d/ d/new=new l>d top=below"),
            odd(
                "a folder goes, and comes again",
                &[(".wh.d", Mark), ("d", Folder), ("d/new", File("new"))],
                Shows("d/ d/deep/(700) d/deep/old=below d/new=new d/old=below l>d top=below"),
            ),
        ),
    ),
    strange(
        "as for a file",
        Shows("d/ d/new=new l>d top=below"),
        over(
            Refuses("no such file or directory"),
            odd(
                "a folder comes, and then its mark",
                &[("d", Folder), ("d/new", File("new")), (".wh.d", Mark)],
                Refuses("file exists"),
            ),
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
    over(
        Shows("d/ d/new=new l>d top=below"),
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
    ),
    odd(
        "all goes, and nobody names the folder",
        &[("d/.wh..wh..opq", Mark)],
        Shows("d/ l>d top=below"),
    ),
    strange(
        "the specification makes no exception for the root",
        Shows("new=new"),
        // Nobody has asked Docker for this one yet. It has to be so, because it unpacks over what is there.
        over(
            Shows("new=new"),
            odd(
                "all goes from the root",
                &[(".wh..wh..opq", Mark), ("new", File("new"))],
                Shows("d/ d/deep/(700) d/deep/old=below d/old=below l>d new=new top=below"),
            ),
        ),
    ),
    // What is above a name.
    strange(
        "only its owner may enter this folder, and now everybody may, though the layer doesn't say so",
        Shows("d/ d/deep/(700) d/deep/new=new d/deep/old=below d/old=below l>d top=below"),
        over(
            Shows("d/ d/deep/(700) d/deep/new=new d/deep/old=below d/old=below l>d top=below"),
            odd(
                "nobody names a folder of below",
                &[("d/deep/new", File("new"))],
                Shows("d/ d/deep/ d/deep/new=new d/deep/old=below d/old=below l>d top=below"),
            ),
        ),
    ),
    odd(
        "nobody names the folders above",
        &[("a/b/new", File("new"))],
        Shows("a/ a/b/ a/b/new=new d/ d/deep/(700) d/deep/old=below d/old=below l>d top=below"),
    ),
    over(
        Refuses("not a directory"),
        odd(
            "the folder above is a file below",
            &[("top/new", File("new"))],
            Shows("d/ d/deep/(700) d/deep/old=below d/old=below l>d top/ top/new=new"),
        ),
    ),
    over(
        Shows("d/ d/deep/(700) d/deep/old=below d/new=new d/old=below l>d top=below"),
        odd(
            "the folder above is a link below",
            &[("l/new", File("new"))],
            Shows("d/ d/deep/(700) d/deep/old=below d/old=below l/ l/new=new top=below"),
        ),
    ),
    over(
        Shows("d/ d/deep/(700) d/deep/old=below l>d top=below"),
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
        Shows("d/ d/deep/(700) d/deep/old=below d/old=below d/same=below l>d top=below"),
        over(
            Shows("d/ d/deep/(700) d/deep/old=below d/old=below d/same=below l>d top=below"),
            odd(
                "one more name for a file below",
                &[("d/same", Same("d/old"))],
                Refuses("no such file or directory"),
            ),
        ),
    ),
    strange(
        "the new name is for the file of below, which only loses its old one",
        Shows("d/ d/deep/(700) d/deep/old=below d/same=below l>d top=below"),
        over(
            Refuses("no such file or directory"),
            odd(
                "a file goes, and gets one more name",
                &[("d/.wh.old", Mark), ("d/same", Same("d/old"))],
                Shows("d/ d/deep/(700) d/deep/old=below l>d top=below"),
            ),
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
    strange(
        "it's the same as unpacking one after the other",
        Shows("d/ d/deep/(700) d/deep/old=below d/old=below l>d new=two top=below"),
        odd(
            "a name comes twice",
            &[("new", File("one")), ("new", File("two"))],
            Refuses("duplicates of file paths not supported"),
        ),
    ),
    odd(
        "dots and slashes that say nothing",
        &[("./d/./new", File("new")), ("/slash", File("new"))],
        Shows("d/ d/deep/(700) d/deep/old=below d/new=new d/old=below l>d slash=new top=below"),
    ),
    strange(
        "carrick refuses every name with two dots, so nobody has to think about where one leads",
        Refuses("`..`"),
        odd(
            "two dots",
            &[("d/../new", File("new"))],
            Shows("d/ d/deep/(700) d/deep/old=below d/old=below l>d new=new top=below"),
        ),
    ),
    strange(
        "nobody means the image's root when they write that",
        Refuses("`..`"),
        odd(
            "two dots at the root",
            &[("../new", File("new"))],
            Shows("d/ d/deep/(700) d/deep/old=below d/old=below l>d new=new top=below"),
        ),
    ),
    strange(
        "carrick makes the folder, as it does for one that no layer names. The root is as far up as a link can lead",
        Shows(
            "d/ d/deep/(700) d/deep/old=below d/old=below l>d out>../../../tmp tmp/ tmp/new=new top=below",
        ),
        odd(
            "through a link that leads out",
            &[("out", Link("../../../tmp")), ("out/new", File("new"))],
            Refuses("no such file or directory"),
        ),
    ),
    strange(
        "it's the same as if the folder were in this layer",
        Shows("d/ d/deep/(700) d/deep/old=below d/new=new d/old=below l>d m>d top=below"),
        // Nobody has asked Docker for this one yet. It has to be so, because it unpacks over what is there.
        over(
            Shows("d/ d/deep/(700) d/deep/old=below d/new=new d/old=below l>d m>d top=below"),
            odd(
                "through a new link to a folder below",
                &[("m", Link("d")), ("m/new", File("new"))],
                Refuses("no such file or directory"),
            ),
        ),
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

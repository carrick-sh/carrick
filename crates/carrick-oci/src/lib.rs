//! Pulls container images from a registry, keeps them on disk, and packs the files of each into one that a machine can map.
//!
//! ```no_run
//! # use carrick_oci::{Limits, Platform, Store, TreeLimits};
//! # use std::{ops::ControlFlow, path::Path};
//! let store = Store::open(Path::new("images"))?;
//! let name = "debian:12".parse()?;
//! let mut watch = |_: carrick_oci::Step<'_>| ControlFlow::Continue(());
//! let image = store.pull(&name, Platform::Arm64, &Limits::default(), &mut watch)?;
//! let packed = image.packed(&TreeLimits::default(), &mut watch)?;
//! # let _: carrick_linux::Image = packed;
//! # Ok::<_, carrick_oci::Error>(())
//! ```
//!
//! [`Image::tree`] puts the layers of an image over each other, as Docker does. It makes no files on the host. The
//! tree says what is there, and its [`contents`](Tree::contents) are read straight out of the layers. A layer that is
//! packed with zstd is refused for now. `docs/linux.md` says what else is missing, and where Docker makes something
//! else of a layer.
//!
//! This crate starts no machine. Each call blocks until it's done, and none needs an async runtime. Whoever
//! doesn't pull images doesn't need this crate, and none of carrick's libraries depends on it.
//!
//! What pulls and keeps images is from `crates/carrick-image` and `crates/carrick-spec` of the old carrick, at 0dca8939e7.
#![deny(clippy::todo)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod digest;
mod error;
mod lock;
mod manifest;
#[cfg(carrick_planted)]
pub mod mistakes;
mod packed;
mod partial;
mod patience;
mod platform;
mod reference;
mod registry;
mod settings;
mod store;
mod tar;
mod tree;
mod unpack;

pub use {
    digest::Digest,
    error::Error,
    manifest::Packed,
    platform::Platform,
    reference::Reference,
    settings::Settings,
    store::{Freed, Image, Layer, Listed, Listing, Name, Store},
    tree::{Attributes, Content, Contents, Entry, FileId, Kind, Tree, TreeLimits, Walk},
};

use std::{ops::ControlFlow, path::Path, time::Duration};

/// How much of what a registry sends we take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes that an image may have, as it is in the registry. Unpacked it's larger.
    pub image: u64,
    /// How long a registry may say nothing at all. After that the pull is over. All that isn't a layer, such as a
    /// manifest, has to be here whole by then.
    pub silence: Duration,
}

impl Limits {
    /// The most bytes of a manifest, and of an image's settings. The specification asks registries to take manifests
    /// of up to this size.
    pub(crate) const DOCUMENT: u64 = 4 << 20;
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            image: 64 << 30,
            silence: Duration::from_secs(60),
        }
    }
}

/// What has just happened. Whoever hears of it can stop the work with [`ControlFlow::Break`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step<'a> {
    /// There is a file for this, and nothing in it yet.
    Begins {
        /// What is on its way.
        what: What<'a>,
        /// How many bytes it will have.
        size: u64,
    },
    /// So many of its bytes are there. It may come more than once with the same number.
    Has {
        /// What is on its way.
        what: What<'a>,
        /// How many bytes are there, from its beginning.
        bytes: u64,
        /// How many it will have.
        size: u64,
    },
    /// All of it is there, on the disk, and it is what it should be. Nobody can find it yet.
    Checked(What<'a>),
    /// It has its name. With the image's own name, the pull is done.
    Kept(What<'a>),
    /// The store had this blob already.
    Known(&'a Digest),
    /// Others are at work in the store, and this goes on once they are done. If one of them is this very thread, with
    /// another [`Store`] for the same folder, that never happens. So whoever can't be sure stops here.
    Waits,
    /// So many bytes of this layer's tar have come out of its packing, from its beginning. Whoever reads the files of an
    /// image hears it with every piece of 128 KiB or less that comes from the disk, with every one that comes out, and
    /// again where the names in a piece are much work. So it may come again with the same number. And all of it comes once
    /// for the names, and once more for the contents.
    Unpacks {
        /// The layer, as it is in the store.
        layer: &'a Digest,
        /// How many bytes. Nobody knows before the end how many there will be.
        bytes: u64,
    },
    /// No image needs this file, and it's about to go.
    Deletes(&'a Path),
}

/// What a step is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What<'a> {
    /// A manifest, the settings or a layer.
    Blob(&'a Digest),
    /// The image's name.
    Name(&'a Name),
    /// All files of the image with this ID, in one.
    Packed(&'a Digest),
}

/// Whoever wants to know how far it is.
pub type Watch<'a> = &'a mut dyn FnMut(Step<'_>) -> ControlFlow<()>;

fn go_on(watch: Watch<'_>, step: Step<'_>) -> Result<(), Error> {
    match watch(step) {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(()) => Err(Error::Stopped),
    }
}

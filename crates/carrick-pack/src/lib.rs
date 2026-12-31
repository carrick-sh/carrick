//! Packs a tree of files into one file, which a machine maps. [`carrick_wire::image`] has the format.
//!
//! It names no personality. Whose a file is, and who may do what with it, are [bytes](OwnerBytes) that a personality makes and
//! understands. Whatever a personality has on top of that, such as files of its own in every image, it adds to the [`Tree`].
#![forbid(unsafe_code)]
#![deny(clippy::todo)]
#![deny(missing_docs)]
#[cfg(carrick_planted)]
pub mod mistakes;
mod tree;

pub use carrick_wire::{WallTime, image::OwnerBytes};
pub use tree::{About, Contents, PackError, Tree, TreePath, WritesIt};

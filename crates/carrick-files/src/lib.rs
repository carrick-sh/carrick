//! Files, folders and links, by single names. What every kind of program shares.
//!
//! Paths, `..`, rights and the numbers of errors are each kind's own.
//!
//! An image comes from outside and may be damaged. So every number in it is checked each time that somebody reads it, and
//! what makes no sense is [`FileEnd::Damaged`]. Nothing in an image can stop the kernel, keep it in a loop or lead it out of
//! that image.
#![no_std]
#![forbid(unsafe_code)]

mod attributes;
mod image;
#[cfg(carrick_planted)]
pub mod later;
mod layer;
mod made;
mod memory;
#[cfg(carrick_planted)]
pub mod mistakes;
mod mounts;
#[cfg_attr(
    test,
    expect(dead_code, reason = "only the model has a check of a whole tree")
)]
mod names;
mod node;
#[cfg_attr(
    test,
    expect(dead_code, reason = "only the model has a check of a whole layer")
)]
mod over;
mod piped;
mod tree;

use carrick_wire::wrong;

pub use attributes::AttributeText;
pub use carrick_wire::{
    WallTime,
    image::{BadImage, BadName, Name, OwnerBytes},
};
pub use layer::*;
pub use made::*;
pub use memory::*;
pub use mounts::*;
pub use node::*;
pub use piped::*;
pub use tree::*;

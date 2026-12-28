//! Reads a packed file on the host, with what only Linux understands in it. The tests of `carrick-oci` have it too.
#[path = "../../../carrick-pack/tests/reader/mod.rs"]
mod any;

pub use any::{Damage, Inside, Packed};
use carrick_linux_abi::Owner;
use std::collections::BTreeMap;

/// What the packed file has for one path.
#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    pub nr: u32,
    pub links: u32,
    pub runnable: bool,
    pub modified: i64,
    pub mode: u32,
    pub owner: (u32, u32),
    pub is: u64,
    pub what: Inside,
}
impl Found {
    fn of(it: any::Found) -> Found {
        let owner: Owner = it.owner.read();
        Found {
            nr: it.nr,
            links: it.links,
            runnable: it.runnable,
            modified: it.modified,
            mode: owner.mode.0,
            owner: (owner.user.0, owner.group.0),
            is: owner.is.0,
            what: it.what,
        }
    }
}
/// Every path in it.
pub fn tree(packed: &Packed) -> Result<BTreeMap<Vec<u8>, Found>, Damage> {
    let tree = packed.tree()?.into_iter();
    Ok(tree.map(|(path, it)| (path, Found::of(it))).collect())
}

//! `::core` is whatever the caller's crate says it is.
extern crate self as core;
pub mod mem {
    pub use std::mem::offset_of;
    pub const fn size_of<T>() -> usize { std::mem::size_of::<T>().next_multiple_of(4) }
}
carrick_wire::record! { struct Header { kind: u8, first: u32 } }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Header { kind: 1, first: 2 })); }

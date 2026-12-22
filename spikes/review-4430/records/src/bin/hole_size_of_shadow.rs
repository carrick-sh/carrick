//! Can `::core` be somebody else's?
extern crate self as core;
mod mem { pub use std::mem::*; }
carrick_wire::record! { struct Header { kind: u8, first: u32 } }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Header { kind: 1, first: 2 })); }

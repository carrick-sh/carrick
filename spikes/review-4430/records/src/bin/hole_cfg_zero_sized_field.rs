//! A missing field of no size hides nothing, but a name that isn't there must fail.
carrick_wire::record! { struct Header { kind: u32, #[cfg(any())] len: [u8; 0], first: u64 } }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Header { kind: 1, first: 2 })); }

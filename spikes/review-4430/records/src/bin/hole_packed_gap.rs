//! packed(2) still leaves a gap of one before a u32.
carrick_wire::record! { #[repr(packed(2))] struct Header { kind: u8, len: u32 } }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Header { kind: 1, len: 2 })); }

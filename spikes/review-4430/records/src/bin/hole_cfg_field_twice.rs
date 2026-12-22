//! Two fields of one name, of which one is there.
carrick_wire::record! { struct Header { #[cfg(any())] kind: [u8; 0], #[cfg(all())] kind: u8, first: u32 } }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Header { kind: 1, first: 2 })); }

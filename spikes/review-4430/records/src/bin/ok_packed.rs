carrick_wire::record! { #[repr(packed)] struct Header { kind: u8, first: u32 } }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Header { kind: 1, first: 2 })); }

carrick_wire::record! { #[repr(packed(2))] struct Header { len: u32, kind: u8 } }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Header { kind: 1, len: 2 })); }

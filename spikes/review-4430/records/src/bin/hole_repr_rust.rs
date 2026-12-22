carrick_wire::record! { #[repr(Rust)] struct Header { kind: u32, len: u32 } }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Header { kind: 1, len: 2 })); }

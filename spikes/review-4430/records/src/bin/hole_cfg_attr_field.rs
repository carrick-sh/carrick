carrick_wire::record! { struct Header { kind: u32, #[cfg_attr(all(), cfg(any()))] len: u32, first: u64 } }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Header { kind: 1, first: 2 })); }

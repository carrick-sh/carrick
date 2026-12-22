carrick_wire::record! { struct Header { #[cfg(any())] last: u8, #[cfg(all())] last: bool } }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Header { last: true })); }

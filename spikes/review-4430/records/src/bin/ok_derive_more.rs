carrick_wire::record! { #[derive(Default)] #[must_use] #[non_exhaustive] struct Header { kind: u32, len: u32 } }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Header::default())); }

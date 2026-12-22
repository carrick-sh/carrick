carrick_wire::record! { #[repr(align(16))] struct Last(u8); }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Last(1))); }

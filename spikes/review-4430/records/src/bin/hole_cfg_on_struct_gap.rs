//! A tuple record's size isn't compared with its field's.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
struct Header(u8, u32);
carrick_wire::record! { #[cfg(any())] struct Header(u8); }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Header(1, 2))); }

//! `$type` that is a macro which names a type alias: the same both times?
macro_rules! t { () => { [u8; len_of::<u32>()] } }
const fn len_of<T>() -> usize { 1 }
carrick_wire::record! { struct Header { kind: t!(), first: u32 } }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Header { kind: [1], first: 2 })); }

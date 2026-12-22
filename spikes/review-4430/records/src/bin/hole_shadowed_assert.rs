//! `assert!` is looked up where the macro is used.
macro_rules! assert { ($($t:tt)*) => {} }
carrick_wire::record! { struct Header { kind: u8, first: u32 } }
fn main() {
    let h = Header { kind: 1, first: 2 };
    println!("{} bytes, 5 of them in fields: {:?}", size_of::<Header>(), carrick_wire::bytes_of(&h));
}

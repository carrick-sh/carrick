//! The macro's own `len_of` is an item, so it isn't hygienic: a type that names a function of the
//! caller's with that name means another one inside the macro.
const fn len_of<T>() -> usize { 1 }
carrick_wire::record! { struct Header { kind: [u8; len_of::<u32>()], first: u32 } }
fn main() {
    let h = Header { kind: [1], first: 2 };
    println!("{} bytes, 5 of them in fields: {:?}", size_of::<Header>(), carrick_wire::bytes_of(&h));
}

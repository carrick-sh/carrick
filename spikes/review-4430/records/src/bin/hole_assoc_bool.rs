//! The same trick picks another type, not only another length.
struct Pick<const N: usize>;
trait Is { type T; }
impl Is for Pick<0> { type T = bool; }
impl Is for Pick<1> { type T = u8; }
const fn len_of<T>() -> usize { 0 }
carrick_wire::record! { struct Header { last: <Pick<{ len_of::<u8>() }> as Is>::T } }
fn main() {
    let h: Header = carrick_wire::Cursor::new(&[7]).take().unwrap();
    println!("{:?}", h.last);
}

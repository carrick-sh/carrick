#[derive(Clone, Copy, Debug)]
struct Header { last: bool }
carrick_wire::record! { #[cfg(any())] struct Header { last: u8 } }
fn main() {
    let last: Header = carrick_wire::Cursor::new(&[7]).take().unwrap();
    println!("{last:?}");
}

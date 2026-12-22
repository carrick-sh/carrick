//! `#[cfg]` takes the struct out, but not the `unsafe impl` for its name.
#[derive(Clone, Copy, Debug)]
struct Last(bool);
carrick_wire::record! { #[cfg(any())] struct Last(u8); }
fn main() {
    let last: Last = carrick_wire::Cursor::new(&[7]).take().unwrap();
    println!("{last:?}");
}

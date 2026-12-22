#[derive(Clone, Copy, Debug)]
struct Name(&'static u64);
carrick_wire::record! { #[cfg(any())] struct Name(u64); }
fn main() {
    let name: Name = carrick_wire::Cursor::new(&[0; 8]).take().unwrap();
    println!("{name:?}");
}

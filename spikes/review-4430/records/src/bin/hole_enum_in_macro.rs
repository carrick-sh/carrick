//! A record made by somebody else's macro.
macro_rules! mine { ($($n:ident: $t:ty),*) => { carrick_wire::record! { struct Header { $($n: $t),* } } } }
mine!(kind: u8, first: u32);
fn main() {}

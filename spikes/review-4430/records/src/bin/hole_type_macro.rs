//! A type that is a macro.
macro_rules! t { () => { bool } }
carrick_wire::record! { struct Header { kind: t!() } }
fn main() {}

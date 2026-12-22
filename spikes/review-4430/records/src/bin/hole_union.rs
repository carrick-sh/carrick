#[derive(Clone, Copy)] union U { a: u8, b: u32 }
carrick_wire::record! { struct Header { kind: U } }
fn main() {}

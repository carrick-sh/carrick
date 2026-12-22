//! A field that is counted four times and is there once. Only the check of each field's place
//! refuses it: the sizes add up to 8, and so does the struct, which has three bytes of nothing.
//! No test of the pull request notices when that check is gone.
carrick_wire::record! { struct Header {
    #[cfg(any())] kind: u8, #[cfg(any())] kind: u8, #[cfg(any())] kind: u8, kind: u8, first: u32,
} }
fn main() { println!("{:?}", carrick_wire::bytes_of(&Header { kind: 1, first: 2 })); }

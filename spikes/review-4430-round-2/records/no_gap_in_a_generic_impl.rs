#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_upper_case_globals, elided_lifetimes_in_paths, unused_imports, unused_macros, non_snake_case)]
use carrick_wire::{record, bytes_of, Record};
struct S<T>(T); impl<T> S<T> { fn f() -> usize { record! { #[derive(Default)] struct Header { kind: u8, first: u32 } } bytes_of(&Header::default()).len() } }
fn main() {}

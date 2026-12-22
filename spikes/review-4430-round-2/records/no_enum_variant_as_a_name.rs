#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_upper_case_globals, elided_lifetimes_in_paths, unused_imports, unused_macros, non_snake_case)]
use carrick_wire::{record, bytes_of, Record};
#[derive(Clone, Copy)] enum E { V { a: u8 }, W }
use E::V as Header;
record! { #[cfg(any())] struct Header { a: u8 } }
fn main() {}

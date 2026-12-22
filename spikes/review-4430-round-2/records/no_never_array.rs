#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_upper_case_globals, elided_lifetimes_in_paths, unused_imports, unused_macros, non_snake_case)]
use carrick_wire::{record, bytes_of, Record};
#[derive(Clone, Copy, Debug, PartialEq, Eq)] enum Never {}
record! { struct Header { a: u32, b: [Never; 0] } }
fn main() {}

#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_upper_case_globals, elided_lifetimes_in_paths, unused_imports, unused_macros, non_snake_case)]
use carrick_wire::{record, bytes_of, Record};
record! { struct Header { a: u64, b: [u64; 0] } }
fn main() { assert_eq!(bytes_of(&Header { a: 1, b: [] }).len(), 8) }

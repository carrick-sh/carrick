#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_upper_case_globals, elided_lifetimes_in_paths, unused_imports, unused_macros, non_snake_case)]
use carrick_wire::{record, bytes_of, Record};
record! { struct Header { all: u32, end: u32, r#type: u32 } }
fn main() { assert_eq!(bytes_of(&Header { all: 1, end: 2, r#type: 3 }).len(), 12) }

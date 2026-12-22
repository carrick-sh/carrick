#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_upper_case_globals, elided_lifetimes_in_paths, unused_imports, unused_macros, non_snake_case)]
use carrick_wire::{record, bytes_of, Record};
record! { #[repr(packed)] struct Header { kind: u8, first: u32 } }
fn main() { assert_eq!(bytes_of(&Header { kind: 1, first: 2 }), [1,2,0,0,0]) }

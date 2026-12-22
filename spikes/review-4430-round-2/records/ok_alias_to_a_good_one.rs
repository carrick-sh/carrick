#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_upper_case_globals, elided_lifetimes_in_paths, unused_imports, unused_macros, non_snake_case)]
use carrick_wire::{record, bytes_of, Record};
#[derive(Clone, Copy)] #[repr(C)] struct Real { kind: u32, first: u32 }
type Header = Real;
record! { #[cfg(any())] struct Header { kind: u32, first: u32 } }
fn main() { assert_eq!(bytes_of(&Real { kind: 1, first: 2 }), [1,0,0,0,2,0,0,0]) }

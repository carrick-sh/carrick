#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_upper_case_globals, elided_lifetimes_in_paths, unused_imports, unused_macros, non_snake_case)]
use carrick_wire::{record, bytes_of, Record};
macro_rules! mk { ($n:ident) => { #[derive(Clone, Copy)] #[repr(C)] struct $n { kind: u8, first: u32 } record! { #[cfg(any())] struct $n { kind: u8, first: u32 } } } }
mk!(Header);
fn main() {}

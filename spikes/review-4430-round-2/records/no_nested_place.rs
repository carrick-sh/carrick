#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_upper_case_globals, elided_lifetimes_in_paths, unused_imports, unused_macros, non_snake_case)]
use carrick_wire::{record, bytes_of, Record};
#[derive(Clone, Copy)] #[repr(C)] struct In(u8); #[derive(Clone, Copy)] #[repr(C)] struct Header(In, u32);
record!(@check Header { 0.0 });
fn main() {}

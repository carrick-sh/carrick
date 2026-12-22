#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_upper_case_globals, elided_lifetimes_in_paths, unused_imports, unused_macros, non_snake_case)]
use carrick_wire::{record, bytes_of, Record};
mod m { #[derive(Clone, Copy)] #[non_exhaustive] pub struct Header { pub a: u32, b: () } }
use m::Header;
record!(@check Header { a });
fn main() {}

#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_upper_case_globals, elided_lifetimes_in_paths, unused_imports, unused_macros, non_snake_case)]
use carrick_wire::{record, bytes_of, Record};
#[derive(Clone, Copy)] #[repr(C)] struct Header<const N: usize = 4> { kind: [u8; N], first: u32 }
record!(@check Header { kind first });
fn is<R: Record>(r: R) -> usize { bytes_of(&r).len() }
fn main() { is(Header::<1> { kind: [1], first: 2 }); }

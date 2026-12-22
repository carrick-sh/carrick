#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_upper_case_globals, elided_lifetimes_in_paths, unused_imports, unused_macros, non_snake_case)]
use carrick_wire::{record, bytes_of, Record};
trait Tr { type A: Copy + core::fmt::Debug; } impl<'a> Tr for &'a () { type A = u8; }
#[derive(Clone, Copy)] struct Header<'a>(<&'a () as Tr>::A);
record!(@check Header { 0 });
fn main() {}

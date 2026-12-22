#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_upper_case_globals, elided_lifetimes_in_paths, unused_imports, unused_macros, non_snake_case)]
use carrick_wire::{record, bytes_of, Record};
#[derive(Clone, Copy)] #[repr(C)] struct In { first: u32 }
#[derive(Clone, Copy)] #[repr(C)] struct Header { kind: bool, i: In }
impl core::ops::Deref for Header { type Target = In; fn deref(&self) -> &In { &self.i } }
record!(@check Header { first });
fn main() {}

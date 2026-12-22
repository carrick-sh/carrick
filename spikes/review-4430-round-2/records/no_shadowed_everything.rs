#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, unused_macros, unused_imports)]
macro_rules! assert { ($($t:tt)*) => {} } macro_rules! offset_of { ($($t:tt)*) => { 0 } } macro_rules! panic { ($($t:tt)*) => { () } }
macro_rules! record { ($($t:tt)*) => {} }
mod carrick_wire2 {} mod for_record { pub const fn field<T>() {} pub const fn size_of<T>() -> usize { 5 } }
use carrick_wire as other; mod core { pub mod mem { pub const fn size_of<T>() -> usize { 5 } } } mod std {}
const fn size_of<T>() -> usize { 5 }
trait Record {} trait Copy {} trait Clone {}
other::record! { struct Header { kind: u8, first: u32 } }
fn main() {}

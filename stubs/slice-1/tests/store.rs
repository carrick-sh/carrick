#![allow(dead_code)]
use carrick_machine::GuestRam; use carrick_wire::*; use std::sync::{Arc, Condvar, Mutex};
/// Where a store may go: its page is translated, and nobody can take it away before the block ends.
#[derive(Clone, Copy)] pub struct Checked<'b> { at: Gpa, len: u32, block: std::marker::PhantomData<&'b ()> }
pub struct Memory { ram: Arc<GuestRam>, code: Code }
impl Memory {
    pub fn store<T: Record>(&self, to: Checked<'_>, value: &T) { let _change = self.code.changing(to); for piece in bytes_of(value).chunks(8) { let _ = piece; } }
    pub fn load<T: Record>(&self, from: Checked<'_>) -> T { self.ram.bytes(from.at, from.len.into()).ok().and_then(|b| b.read(0)).unwrap() }
}
/// Which pages hold code. A store touches at most two of them, because it's at most a page long.
pub struct Code { now: Mutex<u64>, changed: Condvar }
/// "This code is changing." While it exists, nobody starts a translation of these pages, and the old one is gone already.
#[must_use] pub struct Changing<'c> { code: &'c Code, pages: [Option<u64>; 2] }
impl Code { fn changing(&self, _: Checked<'_>) -> Changing<'_> { Changing { code: self, pages: [None; 2] } } }
impl Drop for Changing<'_> { fn drop(&mut self) { self.code.changed.notify_all() } }
/// Every other CPU has left its translated code, and stays out while this exists.
#[must_use] pub struct Alone<'m> { everyone: &'m Everyone }
pub struct Everyone { inside: Mutex<u32>, left: Condvar }
impl Everyone { pub fn stop(&self) -> Alone<'_> { drop(self.left.wait_while(self.inside.lock().unwrap(), |n| *n > 1).unwrap()); Alone { everyone: self } } }
impl Drop for Alone<'_> { fn drop(&mut self) { self.everyone.left.notify_all() } }
record! { struct Frame { ip: u64, cs: u64, flags: u64, sp: u64, ss: u64, } }
fn main() { let f: fn(&Memory, Checked<'_>, &Frame) = Memory::store; let g: fn(&Memory, Checked<'_>) -> [u128x; 1] = Memory::load; std::hint::black_box((f, g)); println!("ok"); }
#[allow(non_camel_case_types)] type u128x = [u64; 2];

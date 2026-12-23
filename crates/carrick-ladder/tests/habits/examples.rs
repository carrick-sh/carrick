//! An example of every habit that a lint forbids. `habits.rs` lints this file, and nobody runs it.
//!
//! `//~` names the lint that must find something on its line, and nothing else may be found. DESIGN.md
//! 3.1 says why each habit is one. `by hand`: the flags of `scripts/lint.sh` let it through.
#![no_std]
extern crate alloc;
extern crate std;

use core::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};

pub enum Shape {
    Dot,
    Line(u32),
    Box([u8; 4]),
}
pub struct Spent(pub u32);
impl Drop for Spent {
    fn drop(&mut self) {}
}
/// # Safety
/// The caller knows why.
pub unsafe fn trusted() -> u32 {
    4
}
pub fn may_fail() -> Result<u32, u32> {
    Ok(1)
}

// ---- numbers ------------------------------------------------------------------------------------

pub fn loses_bits(n: u64) -> u32 {
    n as u32 //~ cast_possible_truncation
}
pub fn wraps(n: u32) -> i32 {
    n as i32 //~ cast_possible_wrap
}
pub fn loses_the_sign(n: i32) -> u32 {
    n as u32 //~ cast_sign_loss
}
pub fn overflows(sent: u64) -> u64 {
    sent + 1 //~ arithmetic_side_effects
}

// ---- bytes --------------------------------------------------------------------------------------

pub fn index(bytes: &[u8], at: usize) -> u8 {
    bytes[at] //~ indexing_slicing
}
/// `clippy.toml` doesn't list this type.
pub fn a_number_from_bytes(bytes: [u8; 4]) -> [f32; 3] {
    [
        f32::from_le_bytes(bytes), //~ little_endian_bytes
        f32::from_be_bytes(bytes), //~ big_endian_bytes
        f32::from_ne_bytes(bytes), //~ host_endian_bytes
    ]
}
pub fn bytes_from_a_number(n: f32) -> [[u8; 4]; 3] {
    [
        n.to_le_bytes(), //~ little_endian_bytes
        n.to_be_bytes(), //~ big_endian_bytes
        n.to_ne_bytes(), //~ host_endian_bytes
    ]
}
/// Those three don't see this one, nor a function that is handed on by name.
pub fn bytes_through_a_reference(n: &u32) -> [u8; 4] {
    n.to_le_bytes() //~ disallowed_methods
}
pub fn every_number() {
    let _ = u16::from_le_bytes; //~ disallowed_methods
    let _ = u16::from_be_bytes; //~ disallowed_methods
    let _ = u16::from_ne_bytes; //~ disallowed_methods
    let _ = u16::to_le_bytes; //~ disallowed_methods
    let _ = u16::to_be_bytes; //~ disallowed_methods
    let _ = u16::to_ne_bytes; //~ disallowed_methods
    let _ = u32::from_le_bytes; //~ disallowed_methods
    let _ = u32::from_be_bytes; //~ disallowed_methods
    let _ = u32::from_ne_bytes; //~ disallowed_methods
    let _ = u32::to_le_bytes; //~ disallowed_methods
    let _ = u32::to_be_bytes; //~ disallowed_methods
    let _ = u32::to_ne_bytes; //~ disallowed_methods
    let _ = u64::from_le_bytes; //~ disallowed_methods
    let _ = u64::from_be_bytes; //~ disallowed_methods
    let _ = u64::from_ne_bytes; //~ disallowed_methods
    let _ = u64::to_le_bytes; //~ disallowed_methods
    let _ = u64::to_be_bytes; //~ disallowed_methods
    let _ = u64::to_ne_bytes; //~ disallowed_methods
    let _ = u128::from_le_bytes; //~ disallowed_methods
    let _ = u128::from_be_bytes; //~ disallowed_methods
    let _ = u128::from_ne_bytes; //~ disallowed_methods
    let _ = u128::to_le_bytes; //~ disallowed_methods
    let _ = u128::to_be_bytes; //~ disallowed_methods
    let _ = u128::to_ne_bytes; //~ disallowed_methods
    let _ = usize::from_le_bytes; //~ disallowed_methods
    let _ = usize::from_be_bytes; //~ disallowed_methods
    let _ = usize::from_ne_bytes; //~ disallowed_methods
    let _ = usize::to_le_bytes; //~ disallowed_methods
    let _ = usize::to_be_bytes; //~ disallowed_methods
    let _ = usize::to_ne_bytes; //~ disallowed_methods
    let _ = i16::from_le_bytes; //~ disallowed_methods
    let _ = i16::from_be_bytes; //~ disallowed_methods
    let _ = i16::from_ne_bytes; //~ disallowed_methods
    let _ = i16::to_le_bytes; //~ disallowed_methods
    let _ = i16::to_be_bytes; //~ disallowed_methods
    let _ = i16::to_ne_bytes; //~ disallowed_methods
    let _ = i32::from_le_bytes; //~ disallowed_methods
    let _ = i32::from_be_bytes; //~ disallowed_methods
    let _ = i32::from_ne_bytes; //~ disallowed_methods
    let _ = i32::to_le_bytes; //~ disallowed_methods
    let _ = i32::to_be_bytes; //~ disallowed_methods
    let _ = i32::to_ne_bytes; //~ disallowed_methods
    let _ = i64::from_le_bytes; //~ disallowed_methods
    let _ = i64::from_be_bytes; //~ disallowed_methods
    let _ = i64::from_ne_bytes; //~ disallowed_methods
    let _ = i64::to_le_bytes; //~ disallowed_methods
    let _ = i64::to_be_bytes; //~ disallowed_methods
    let _ = i64::to_ne_bytes; //~ disallowed_methods
    let _ = i128::from_le_bytes; //~ disallowed_methods
    let _ = i128::from_be_bytes; //~ disallowed_methods
    let _ = i128::from_ne_bytes; //~ disallowed_methods
    let _ = i128::to_le_bytes; //~ disallowed_methods
    let _ = i128::to_be_bytes; //~ disallowed_methods
    let _ = i128::to_ne_bytes; //~ disallowed_methods
    let _ = isize::from_le_bytes; //~ disallowed_methods
    let _ = isize::from_be_bytes; //~ disallowed_methods
    let _ = isize::from_ne_bytes; //~ disallowed_methods
    let _ = isize::to_le_bytes; //~ disallowed_methods
    let _ = isize::to_be_bytes; //~ disallowed_methods
    let _ = isize::to_ne_bytes; //~ disallowed_methods
}
/// # Safety
/// None. It's what the lint is for.
pub unsafe fn bytes_through_a_pointer(from: *const u32, to: *mut u32, bytes: &mut [u8]) {
    let there = core::ptr::NonNull::from(&mut *bytes).cast::<u32>();
    // SAFETY: as above.
    unsafe {
        let _it = core::slice::from_raw_parts(from, 1); //~ disallowed_methods
        let _it = core::slice::from_raw_parts_mut(to, 1); //~ disallowed_methods
        let _it = bytes.align_to::<u32>(); //~ disallowed_methods
        let _it = bytes.align_to_mut::<u32>(); //~ disallowed_methods
        let _it = core::ptr::slice_from_raw_parts(from, 1); //~ disallowed_methods
        let _it = core::ptr::slice_from_raw_parts_mut(to, 1); //~ disallowed_methods
        let _it = core::ptr::NonNull::slice_from_raw_parts(there, 1); //~ disallowed_methods
        // `Vec`, `String` and `AtomicU32`. Under their own names, two lints would find these lines.
        let _it = H::from_raw_parts(to.cast(), 1, 1); //~ disallowed_methods
        let _it = F::from_raw_parts(to.cast(), 1, 1); //~ disallowed_methods
        let _it = M::from_ptr(to); //~ disallowed_methods
        let _it = core::mem::transmute::<u32, Spent>(1); //~ disallowed_methods
        let _it = core::mem::transmute_copy::<u32, Spent>(&1); //~ disallowed_methods
        let _it = core::ptr::read(from); //~ disallowed_methods
        let _it = from.read(); //~ disallowed_methods
        let _it = to.read(); //~ disallowed_methods
        let _it = there.read(); //~ disallowed_methods
        let _it = core::ptr::read_volatile(from); //~ disallowed_methods
        let _it = from.read_volatile(); //~ disallowed_methods
        let _it = to.read_volatile(); //~ disallowed_methods
        let _it = there.read_volatile(); //~ disallowed_methods
        let _it = core::ptr::read_unaligned(from); //~ disallowed_methods
        let _it = from.read_unaligned(); //~ disallowed_methods
        let _it = to.read_unaligned(); //~ disallowed_methods
        let _it = there.read_unaligned(); //~ disallowed_methods
        core::ptr::write_unaligned(to, 1); //~ disallowed_methods
        to.write_unaligned(1); //~ disallowed_methods
        there.write_unaligned(1); //~ disallowed_methods
        core::ptr::copy(from, to, 1); //~ disallowed_methods
        from.copy_to(to, 1); //~ disallowed_methods
        to.copy_to(to, 1); //~ disallowed_methods
        to.copy_from(from, 1); //~ disallowed_methods
        there.copy_to(there, 1); //~ disallowed_methods
        there.copy_from(there, 1); //~ disallowed_methods
        core::ptr::copy_nonoverlapping(from, to, 1); //~ disallowed_methods
        from.copy_to_nonoverlapping(to, 1); //~ disallowed_methods
        to.copy_to_nonoverlapping(to, 1); //~ disallowed_methods
        to.copy_from_nonoverlapping(from, 1); //~ disallowed_methods
        there.copy_to_nonoverlapping(there, 1); //~ disallowed_methods
        there.copy_from_nonoverlapping(there, 1); //~ disallowed_methods
    }
}
/// An address can be a number too.
pub fn a_number_from_an_address(old: Ipv4Addr, new: Ipv6Addr) {
    let _it = old.octets(); //~ disallowed_methods
    let _it = old.to_bits(); //~ disallowed_methods
    let _it = new.octets(); //~ disallowed_methods
    let _it = new.to_bits(); //~ disallowed_methods
}

// ---- stops, cases and results -------------------------------------------------------------------

pub fn stops(n: Option<u32>) -> u32 {
    n.unwrap() //~ unwrap_used
}
pub fn stops_with_a_text(n: Option<u32>) -> u32 {
    n.expect("there") //~ expect_used
}
pub fn stops_by_hand() {
    panic!("here") //~ panic
}
pub fn stops_as_if_it_never_did() {
    unreachable!("nobody comes here") //~ unreachable
}
pub fn stops_until_somebody_writes_it() {
    unimplemented!("not here") //~ unimplemented
}
pub fn stops_without_a_law(n: u32) {
    assert!(n > 1); //~ disallowed_macros
}
pub fn stops_unless_they_are_equal(n: u32) {
    assert_eq!(n, 1); //~ disallowed_macros
}
pub fn stops_if_they_are_equal(n: u32) {
    assert_ne!(n, 1); //~ disallowed_macros
}
pub fn swallows_a_case(shape: &Shape) -> u32 {
    match shape {
        Shape::Line(length) => *length,
        _ => 0, //~ wildcard_enum_match_arm
    }
}
pub fn ignores_an_error() {
    let _ = may_fail(); //~ let_underscore_must_use
}
pub fn ignores_an_error_politely() {
    may_fail().ok(); //~ unused_result_ok
}
pub fn drops_an_error() {
    may_fail(); //~ unused_must_use
}

// ---- unsafe code, and values that must be spent -------------------------------------------------

pub fn gives_no_reason() -> u32 {
    unsafe { trusted() } //~ undocumented_unsafe_blocks
}
/// # Safety
/// The caller knows why.
pub unsafe fn has_no_block() -> u32 {
    trusted() //~ E0133
}
pub fn forgets(what: Spent) {
    core::mem::forget(what) //~ mem_forget
}

// ---- parameters that change places --------------------------------------------------------------

#[rustfmt::skip]
pub fn one_bool(yes: bool) -> u32 { //~ fn_params_excessive_bools
    u32::from(yes)
}

// ---- big locals ---------------------------------------------------------------------------------

pub fn small_frame() -> u8 {
    let all = [1u8; 1900];
    core::hint::black_box(&all).iter().fold(0, |sum, n| sum ^ n)
}
#[rustfmt::skip]
pub fn big_frame() -> u8 { //~ large_stack_frames
    let all = [1u8; 2100];
    core::hint::black_box(&all).iter().fold(0, |sum, n| sum ^ n)
}

// ---- hiding a finding ---------------------------------------------------------------------------

#[allow(dead_code, reason = "an `allow` stays when its reason has gone")] //~ allow_attributes
fn hidden() {}
#[expect(dead_code)] //~ allow_attributes_without_reason
fn hidden_without_a_reason() {}
#[expect(dead_code, reason = "somebody uses it now")] //~ unfulfilled_lint_expectations
pub fn not_hidden() {}

// ---- code that isn't there ----------------------------------------------------------------------

#[cfg(carrick_planted)]
pub fn a_planted_mistake() {}
#[cfg(carrick_plantde)] //~ unexpected_cfgs
pub fn a_misspelled_mistake() {}

pub fn not_written_yet() {
    todo!("its piece hasn't landed") //~ todo by hand
}
#[deny(clippy::todo, reason = "its piece has landed")]
pub mod landed {
    pub fn not_written_yet() {
        todo!("it should have been") //~ todo
    }
}

// ---- names that everybody sees ------------------------------------------------------------------

impl Shape {
    // Clippy says nothing about a public name if it may not change.
    #[rustfmt::skip]
    pub fn into_line(&self) -> Shape { //~ wrong_self_convention
        Shape::Line(1)
    }
}

// ---- functions that `clippy.toml` lists ---------------------------------------------------------

pub fn waits_for_nothing(time: Duration) {
    std::thread::sleep(time); //~ disallowed_methods
}
pub fn changes_the_process() -> std::io::Result<()> {
    // SAFETY: nobody calls it.
    unsafe { std::env::set_var("A", "1") }; //~ disallowed_methods
    // SAFETY: as above.
    unsafe { std::env::remove_var("A") }; //~ disallowed_methods
    std::env::set_current_dir("/") //~ disallowed_methods
}
pub fn writes_a_program() -> std::fs::Permissions {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    std::fs::OpenOptions::new().mode(0o755); //~ disallowed_methods
    let mut may_run = std::fs::Permissions::from_mode(0o755); //~ disallowed_methods
    may_run.set_mode(0o700); //~ disallowed_methods
    may_run
}

// ---- types that `clippy.toml` lists -------------------------------------------------------------

pub type A = alloc::boxed::Box<u8>; //~ disallowed_types
pub type B = alloc::collections::BTreeMap<u8, u8>; //~ disallowed_types
pub type C = alloc::collections::BTreeSet<u8>; //~ disallowed_types
pub type D = alloc::collections::VecDeque<u8>; //~ disallowed_types
pub type E = alloc::rc::Rc<u8>; //~ disallowed_types
pub type F = alloc::string::String; //~ disallowed_types
pub type G = alloc::sync::Arc<u8>; //~ disallowed_types
pub type H = alloc::vec::Vec<u8>; //~ disallowed_types
pub type I = std::collections::HashMap<u8, u8>; //~ disallowed_types
pub type J = core::sync::atomic::AtomicBool; //~ disallowed_types
pub type K = core::sync::atomic::AtomicU8; //~ disallowed_types
pub type L = core::sync::atomic::AtomicU16; //~ disallowed_types
pub type M = core::sync::atomic::AtomicU32; //~ disallowed_types
pub type N = core::sync::atomic::AtomicU64; //~ disallowed_types
pub type O = core::sync::atomic::AtomicUsize; //~ disallowed_types
pub type P = core::sync::atomic::AtomicI32; //~ disallowed_types
pub type Q = core::sync::atomic::AtomicI64; //~ disallowed_types
pub type R = core::sync::atomic::AtomicIsize; //~ disallowed_types
pub type S = core::sync::atomic::AtomicPtr<u8>; //~ disallowed_types
pub type T = core::sync::atomic::AtomicI8; //~ disallowed_types
pub type U = core::sync::atomic::AtomicI16; //~ disallowed_types

// ---- a library in somebody else's process -------------------------------------------------------

pub fn ends_the_process() {
    std::process::exit(1) //~ exit
}
pub fn writes_where_nobody_asked() {
    std::println!("1"); //~ print_stdout
    std::eprintln!("1"); //~ print_stderr
}

// ---- tests that don't run -----------------------------------------------------------------------

#[test]
#[ignore] //~ ignore_without_reason
fn is_never_run() {}

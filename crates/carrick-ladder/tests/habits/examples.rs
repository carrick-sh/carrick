//! An example of every habit that a lint forbids. `habits.rs` lints this file, and nobody runs it.
//!
//! `//~` names the lint that must find something on its line, and nothing else may be found. DESIGN.md
//! 3.1 says why each habit is one. `by hand`: the flags of `scripts/lint.sh` let it through.
#![no_std]
extern crate alloc;
extern crate std;

use core::time::Duration;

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

// ---- stops, cases and results -------------------------------------------------------------------

pub fn stops(n: Option<u32>) -> u32 {
    n.unwrap() //~ unwrap_used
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

// ---- tests that don't run -----------------------------------------------------------------------

#[test]
#[ignore] //~ ignore_without_reason
fn is_never_run() {}

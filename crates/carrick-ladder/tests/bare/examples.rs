//! What `bare.rs` must find, and what it must leave alone. Nobody runs this.
//!
//! `//~` names the item on its line that has to be found, and `//until` one that is excused until it has a type. Nothing
//! else may be found.
use core::{marker::PhantomData, ptr::NonNull, sync::atomic::AtomicU64};

/// The one field of a type is where the type is defined.
pub struct Fd(u32);
pub struct Flags<C>(u64, PhantomData<C>);
pub struct Name([u8; 8]);
type Alias = u32;

// ---- found --------------------------------------------------------------------------------------

pub fn takes(n: u32) {} //~ takes
pub fn gives() -> usize { //~ gives
    0
}
pub fn takes_bytes(from: &[u8]) {} //~ takes_bytes
pub fn takes_an_array(from: &mut [u8; 16]) {} //~ takes_an_array
pub fn takes_words(from: &[u64]) {} //~ takes_words
pub fn gives_two() -> (Fd, i64) { //~ gives_two
    (Fd(0), 0)
}
pub fn may_take(n: Option<u32>) {} //~ may_take
pub fn takes_a_range(n: core::ops::Range<u64>) {} //~ takes_a_range
pub fn by_another_name(n: Alias) {} //~ by_another_name
pub fn hands_on(f: impl FnOnce(&mut [u8])) {} //~ hands_on
pub fn asks_for(f: impl Fn(Fd) -> u64) {} //~ asks_for
pub fn hands_on_by_name<F: Fn(&[u8])>(f: F) {} //~ hands_on_by_name
pub fn hands_on_below<F>(f: F) //~ hands_on_below
where
    F: Fn(usize),
{
}
pub fn hands_on_later(f: &dyn Fn(u16), g: Fd) {} //~ hands_on_later
pub fn hands_on_plainly(f: fn(u8)) {} //~ hands_on_plainly
pub fn counts() -> impl Iterator<Item = u32> { //~ counts
    0..1
}
fn even_a_private_one(n: u8) {} //~ even_a_private_one
pub struct Two {
    pub at: u64, //~ at
    pub len: usize, //~ len
    pub fd: Fd,
}
pub enum Either {
    /// A variant isn't a type.
    One(u32), //~ 0
    Other { code: i32 }, //~ code
}
pub trait Dictates {
    fn dictated(&self, n: u64); //~ dictated
}
macro_rules! makes {
    ($name:ident) => {
        pub fn $name(n: u32) {}
    };
}
makes!(made_by_a_macro); //~ made_by_a_macro

pub fn from_another_crate(n: core::ffi::c_int) {} //~ from_another_crate
pub fn never_zero(n: core::num::NonZeroU32) {} //~ never_zero
pub struct Kept {
    pub long: core::ffi::c_ulong, //~ long
    pub fd: Fd,
}
/// What an implementation chooses itself.
pub trait Takes<T> {
    type Out;
    fn take(self, n: T) -> Self::Out;
}
impl Takes<u64> for Fd { //~ Takes
    type Out = Fd;
    fn take(self, n: u64) -> Fd {
        self
    }
}
impl Takes<Fd> for Fd {
    type Out = u16; //~ Out
    fn take(self, n: Fd) -> u16 {
        0
    }
}
impl From<Fd> for u32 { //~ From
    fn from(fd: Fd) -> u32 {
        fd.0
    }
}

impl TryFrom<Fd> for Name {
    /// Bare: what didn't fit.
    type Error = u32;
    fn try_from(fd: Fd) -> Result<Name, u32> {
        Err(fd.0)
    }
}
/// Bare: nothing here either.
impl PartialEq<Name> for Fd { //~ PartialEq
    fn eq(&self, _: &Name) -> bool {
        false
    }
}

/// Bare:
pub fn gives_no_reason(n: u32) {} //~ gives_no_reason
/// Bare until: a set of CPUs.
pub fn names_no_issue(n: u64) {} //~ names_no_issue
/// Bare since #1: a set of CPUs.
pub fn has_another_word(n: u64) {} //~ has_another_word
/// Bare: there is nothing here.
pub fn needs_no_exception(fd: Fd) {} //~ needs_no_exception
/// Bare: nor here.
pub struct NeedsNone(Fd, Fd); //~ NeedsNone
/// Bare: `done` and `left` are counts.
pub struct HasGrown {
    pub done: usize,
    pub left: usize,
    pub came_later: u64, //~ came_later
}
/// Bare: `done` and `gone` are counts.
pub struct HasShrunk { //~ HasShrunk
    pub done: usize,
    pub gone: Fd,
}
/// Bare: all of them are counts.
pub struct NamesNone { //~ NamesNone
    pub done: usize, //~ done
    pub left: usize, //~ left
}

// ---- waits for a type ---------------------------------------------------------------------------

/// Bare until #1: a set of CPUs.
pub fn will_have_a_type(cpus: u64) {} //until will_have_a_type
/// Bare until #1: `asleep` and `coming` are sets of CPUs.
pub struct WillHaveTypes {
    pub asleep: u64, //until asleep
    pub coming: u64, //until coming
}

// ---- left alone ---------------------------------------------------------------------------------

pub fn typed(fd: Fd, name: &Name, more: Option<&[Fd]>) -> Result<Fd, ()> {
    Err(())
}
pub fn says_yes_or_no(fd: Fd) -> bool {
    false
}
/// Text is text.
pub fn text(name: &str) {}
/// Where something is in memory, and whoever uses it says why that's allowed.
pub fn points(at: *const u8, to: NonNull<u64>) {}
impl Dictates for Fd {
    fn dictated(&self, n: u64) {}
}
/// A trait of ours for numbers takes nothing out of a type, and puts nothing in.
pub trait Plain {}
impl Plain for u64 {}
/// Bare: makes the type.
impl From<u32> for Fd {
    fn from(raw: u32) -> Fd {
        Fd(raw)
    }
}
pub struct Shared {
    pub count: AtomicU64,
    _gap: [u8; 4],
}
impl Fd {
    /// What a program calls it.
    ///
    /// Bare: makes the type.
    pub fn new(raw: u32) -> Fd {
        Fd(raw)
    }
}
/// Bare: `done` and
/// `left` are counts.
///
/// And more to say, about `Fd` for example.
pub struct Counted {
    pub done: usize,
    pub left: usize,
}
pub struct Mixed {
    pub fd: Fd,
    /// Bare: a count.
    pub left: usize,
}

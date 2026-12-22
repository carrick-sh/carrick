//! The test runner, and what tests need: a CPU made of host threads, and a second personality.
#![expect(dead_code, unused_variables, reason = "the bodies are still `todo!()`")]

pub mod fake_cpu;
pub mod toy;

/// Rules that the compiler holds. Each has the smallest change that makes it build beside it.
///
/// `cargo test` on stable accepts any error, so CI also sets `RUSTC_BOOTSTRAP=1`, which makes it
/// check the error's code. `let _: fn(..) = ..` makes the compiler build a function that isn't
/// called, because a wrong lock order only fails in a full build.
#[cfg(doctest)]
pub mod must_not_compile {
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(object: &Gate<Clock, ObjectL, Fake>, pages: &Gate<Clock, PagesL, Fake>, at: &mut At<Top>) {
    ///     pages.with(at, |_, at| object.with(at, |_, _| ()))
    /// }
    /// let _: fn(&_, &_, &mut At<Top>) = f;
    /// ```
    /// The other way round:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(object: &Gate<Clock, ObjectL, Fake>, pages: &Gate<Clock, PagesL, Fake>, at: &mut At<Top>) {
    ///     object.with(at, |_, at| pages.with(at, |_, _| ()))
    /// }
    /// let _: fn(&_, &_, &mut At<Top>) = f;
    /// ```
    pub mod lock_out_of_order {}

    /// ```compile_fail,E0277
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(a: &Gate<Clock, ObjectL, Fake>, b: &Gate<Clock, PagesL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     a.with(at, |_, at| b.wait(at, me, Instant(1), Until::default()).is_ok());
    /// }
    /// let _: fn(&_, &_, &mut At<Top>, &Current<Fake>) = f;
    /// ```
    /// First one, then the other:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(a: &Gate<Clock, ObjectL, Fake>, b: &Gate<Clock, PagesL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     a.with(at, |_, at| ());
    ///     b.wait(at, me, Instant(1), Until::default()).is_ok();
    /// }
    /// let _: fn(&_, &_, &mut At<Top>, &Current<Fake>) = f;
    /// ```
    pub mod sleep_under_a_spinlock {}

    /// ```compile_fail,E0277
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_mem::{Pool, Ref};
    /// use carrick_sync::*;
    /// fn f(gate: &Gate<Clock, ObjectL, Fake>, pool: &'static Pool<u32>, at: &mut At<Top>) {
    ///     gate.with(at, |_, at| Ref::new(at, pool, 7).is_ok());
    /// }
    /// let _: fn(&_, &'static _, &mut At<Top>) = f;
    /// ```
    /// Allocated before the lock:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_mem::{Pool, Ref};
    /// use carrick_sync::*;
    /// fn f(gate: &Gate<Clock, ObjectL, Fake>, pool: &'static Pool<u32>, at: &mut At<Top>) {
    ///     let new = Ref::new(at, pool, 7);
    ///     gate.with(at, |_, at| new.is_ok());
    /// }
    /// let _: fn(&_, &'static _, &mut At<Top>) = f;
    /// ```
    pub mod allocate_under_a_spinlock {}

    /// ```compile_fail,E0061
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_kernel::{Loan, OldSpace};
    /// use carrick_mem::Shootdown;
    /// use carrick_sync::*;
    /// fn f(pages: Shootdown<Fake>, space: OldSpace<Fake>, loan: Loan<Fake>, at: &mut At<Top>) {
    ///     pages.release(at);
    ///     space.release(at);
    ///     loan.release();
    /// }
    /// let _: fn(_, _, _, &mut At<Top>) = f;
    /// ```
    /// With it:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_kernel::{Loan, OldSpace};
    /// use carrick_mem::Shootdown;
    /// use carrick_sync::*;
    /// fn f(pages: Shootdown<Fake>, space: OldSpace<Fake>, loan: Loan<Fake>, at: &mut At<Top>) {
    ///     pages.release(at);
    ///     space.release(at);
    ///     loan.release(at);
    /// }
    /// let _: fn(_, _, _, &mut At<Top>) = f;
    /// ```
    pub mod release_without_the_token {}

    /// Even for a CPU whose own parts could move, as KVM's could.
    /// ```compile_fail,E0277
    /// use carrick_machine::*;
    /// struct Movable { file: std::fs::File, seat: Seated }
    /// fn f(cpu: Movable) {
    ///     std::thread::spawn(move || drop(cpu));
    /// }
    /// ```
    /// Its seat may still move, until the thread sits down:
    /// ```
    /// use carrick_machine::*;
    /// struct Movable { file: std::fs::File, seat: Seated }
    /// fn f(file: std::fs::File, seat: Seat) {
    ///     std::thread::spawn(move || drop(Movable { file, seat: seat.sit() }));
    /// }
    /// ```
    pub mod cpu_moved_to_another_thread {}

    /// ```compile_fail,E0277
    /// use carrick_ladder::{fake_cpu::Fake, toy::Refusal};
    /// use carrick_sync::*;
    /// fn f(gate: &Gate<Clock, ObjectL, Fake>, at: &mut At<Top>, me: &Current<Fake>) -> Result<(), Refusal> {
    ///     Ok(gate.wait(at, me, Instant(1), Until::default())?)
    /// }
    /// ```
    /// Only as itself:
    /// ```
    /// use carrick_ladder::{fake_cpu::Fake, toy::Refusal};
    /// use carrick_sync::*;
    /// fn f(gate: &Gate<Clock, ObjectL, Fake>, at: &mut At<Top>, me: &Current<Fake>) -> Result<(), Ended> {
    ///     Ok(gate.wait(at, me, Instant(1), Until::default())?)
    /// }
    /// ```
    pub mod ended_into_an_error_code {}
}

//! The test runner, and what tests need: a CPU made of host threads, a real CPU without a kernel, and
//! a second personality.
#![cfg_attr(target_os = "none", no_std)]

#[cfg(not(target_os = "none"))]
pub mod alone;
#[cfg(not(target_os = "none"))]
pub mod any_calls;
#[cfg(not(target_os = "none"))]
pub mod apart;
#[cfg(not(target_os = "none"))]
pub mod ask;
pub mod barrier;
#[cfg(not(target_os = "none"))]
pub mod cpus;
#[cfg(not(target_os = "none"))]
pub mod crash;
#[cfg(not(target_os = "none"))]
pub mod directly;
#[cfg(not(target_os = "none"))]
pub mod early;
#[cfg(not(target_os = "none"))]
pub mod facts;
#[cfg(not(target_os = "none"))]
pub mod fake_cpu;
#[cfg(not(target_os = "none"))]
pub mod first;
#[cfg(not(target_os = "none"))]
pub mod folder;
#[cfg(not(target_os = "none"))]
pub mod forms;
#[cfg(not(target_os = "none"))]
pub mod gets_on;
#[cfg(not(target_os = "none"))]
pub mod hosted;
#[cfg(not(target_os = "none"))]
pub mod images;
pub mod kernels;
#[cfg(not(target_os = "none"))]
pub mod lanes;
#[cfg(not(target_os = "none"))]
pub mod layers;
#[cfg(not(target_os = "none"))]
pub mod lines;
#[cfg(target_os = "linux")]
pub mod listen;
#[cfg(not(target_os = "none"))]
pub mod look_cost;
#[cfg(target_os = "linux")]
pub mod loses;
#[cfg(not(target_os = "none"))]
pub mod meetings;
#[cfg(carrick_planted)]
pub mod mistakes;
#[cfg(not(target_os = "none"))]
pub mod named;
#[cfg(not(target_os = "none"))]
pub mod native;
pub mod old_entries;
pub mod one_each;
#[cfg(not(target_os = "none"))]
pub mod packed;
#[cfg(not(target_os = "none"))]
pub mod part;
#[cfg(not(target_os = "none"))]
pub mod plant;
#[cfg(not(target_os = "none"))]
pub mod programs;
#[cfg(not(target_os = "none"))]
pub mod random;
#[cfg(not(target_os = "none"))]
pub mod reach;
#[cfg(not(target_os = "none"))]
pub mod ready;
#[cfg(not(target_os = "none"))]
pub mod reasons;
#[cfg(not(target_os = "none"))]
pub mod rebalance;
#[cfg(not(target_os = "none"))]
pub mod refused;
#[cfg(not(target_os = "none"))]
pub mod rounds;
#[cfg(not(target_os = "none"))]
pub mod run;
#[cfg(not(target_os = "none"))]
pub mod shell_session;
#[cfg(not(target_os = "none"))]
pub mod ships;
#[cfg(not(target_os = "none"))]
pub mod soft_arm64;
#[cfg(not(target_os = "none"))]
pub mod sources;
#[cfg(not(target_os = "none"))]
pub mod take;
#[cfg(not(target_os = "none"))]
pub mod times;
#[cfg(not(target_os = "none"))]
pub mod trees;
#[cfg(not(target_os = "none"))]
pub mod under_miri;
#[cfg(not(target_os = "none"))]
pub mod yardstick;

pub use carrick_toy::{self as toy, hoard};

/// The least that a pool can hold, for tests.
pub struct Thing;
impl carrick_mem::Pooled for Thing {
    fn last(&mut self, _: &mut carrick_sync::At<'_, carrick_sync::Drain>) {}
}

/// Rules that the compiler holds. Each has the smallest change that makes it build beside it.
///
/// `cargo test` on stable accepts any error, so CI also sets `RUSTC_BOOTSTRAP=1`, which makes it
/// check the error's code. `let _: fn(..) = ..` makes the compiler build a function that isn't
/// called, because a wrong lock order only fails in a full build.
#[cfg(doctest)]
pub mod must_not_compile {
    /// ```compile_fail,E0308
    /// use carrick_ladder::times::{InDocker, OnCarrick, Turn};
    /// fn f(docker: InDocker, carrick: OnCarrick) -> Turn {
    ///     Turn { docker: carrick, carrick: docker }
    /// }
    /// let _: fn(InDocker, OnCarrick) -> Turn = f;
    /// ```
    /// Each in its place:
    /// ```
    /// use carrick_ladder::times::{InDocker, OnCarrick, Turn};
    /// fn f(docker: InDocker, carrick: OnCarrick) -> Turn {
    ///     Turn { docker, carrick }
    /// }
    /// let _: fn(InDocker, OnCarrick) -> Turn = f;
    /// ```
    pub mod carricks_time_for_dockers {}

    /// With a file's turn nobody tells the many who may watch a pipe:
    /// ```compile_fail,E0308
    /// use carrick_kernel::pipe::{Reader, Untold};
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(pipe: &Reader<Fake>, file: &Mutex<(), SizeL, Fake>, rest: Untold, at: &mut At<Top>, me: &Current<Fake>) {
    ///     let _ = file.with(at, me, Until::default(), |_, at| pipe.tells(at, rest));
    /// }
    /// let _: fn(&_, &_, Untold, &mut At<Top>, &Current<Fake>) = f;
    /// ```
    /// After it:
    /// ```
    /// use carrick_kernel::pipe::{Reader, Untold};
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(pipe: &Reader<Fake>, file: &Mutex<(), SizeL, Fake>, rest: Untold, at: &mut At<Top>, me: &Current<Fake>) {
    ///     let _ = file.with(at, me, Until::default(), |_, _| ());
    ///     pipe.tells(at, rest)
    /// }
    /// let _: fn(&_, &_, Untold, &mut At<Top>, &Current<Fake>) = f;
    /// ```
    pub mod a_pipes_rest_in_a_files_turn {}

    /// Whoever has a pipe's turn never asks for a file's:
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(pipe: &Mutex<(), StreamL, Fake>, file: &Mutex<(), SizeL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     let _ = pipe.with(at, me, Until::default(), |_, at| file.with(at, me, Until::default(), |_, _| ()));
    /// }
    /// let _: fn(&_, &_, &mut At<Top>, &Current<Fake>) = f;
    /// ```
    /// The other way round:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(pipe: &Mutex<(), StreamL, Fake>, file: &Mutex<(), SizeL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     let _ = file.with(at, me, Until::default(), |_, at| pipe.with(at, me, Until::default(), |_, _| ()));
    /// }
    /// let _: fn(&_, &_, &mut At<Top>, &Current<Fake>) = f;
    /// ```
    pub mod a_pipes_turn_outside_of_a_files {}

    /// Whoever has a pipe's turn never asks for another one's:
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(one: &Mutex<(), StreamL, Fake>, other: &Mutex<(), StreamL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     let _ = one.with(at, me, Until::default(), |_, at| other.with(at, me, Until::default(), |_, _| ()));
    /// }
    /// let _: fn(&_, &_, &mut At<Top>, &Current<Fake>) = f;
    /// ```
    /// Both at once:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(one: &Mutex<(), StreamL, Fake>, other: &Mutex<(), StreamL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     let _ = one.with_both(other, at, me, Until::default(), |_, _, _| ());
    /// }
    /// let _: fn(&_, &_, &mut At<Top>, &Current<Fake>) = f;
    /// ```
    pub mod a_pipes_turn_in_another_ones {}

    /// And never for two at once:
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(one: &Mutex<(), StreamL, Fake>, other: &Mutex<(), StreamL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     let _ = one.with(at, me, Until::default(), |_, at| one.with_both(other, at, me, Until::default(), |_, _, _| ()));
    /// }
    /// let _: fn(&_, &_, &mut At<Top>, &Current<Fake>) = f;
    /// ```
    /// After it:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(one: &Mutex<(), StreamL, Fake>, other: &Mutex<(), StreamL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     let _ = one.with(at, me, Until::default(), |_, _| ());
    ///     let _ = one.with_both(other, at, me, Until::default(), |_, _, _| ());
    /// }
    /// let _: fn(&_, &_, &mut At<Top>, &Current<Fake>) = f;
    /// ```
    pub mod two_turns_in_a_pipes {}

    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(members: &Gate<Clock, MembersL, Fake>, pages: &Gate<Clock, PagesL, Fake>, at: &mut At<Top>) {
    ///     pages.with(at, |_, at| members.with(at, |_, _| ()))
    /// }
    /// let _: fn(&_, &_, &mut At<Top>) = f;
    /// ```
    /// The other way round:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(members: &Gate<Clock, MembersL, Fake>, pages: &Gate<Clock, PagesL, Fake>, at: &mut At<Top>) {
    ///     members.with(at, |_, at| pages.with(at, |_, _| ()))
    /// }
    /// let _: fn(&_, &_, &mut At<Top>) = f;
    /// ```
    pub mod lock_out_of_order {}

    /// The pages come after an object in the order. But they're under the kernel's one lock, and an object is to have its own.
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(object: &Gate<Clock, ObjectL, Fake>, pages: &Gate<Clock, PagesL, Fake>, at: &mut At<Top>) {
    ///     object.with(at, |_, at| pages.with(at, |_, _| ()))
    /// }
    /// let _: fn(&_, &_, &mut At<Top>) = f;
    /// ```
    /// One after the other:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(object: &Gate<Clock, ObjectL, Fake>, pages: &Gate<Clock, PagesL, Fake>, at: &mut At<Top>) {
    ///     object.with(at, |_, _| ());
    ///     pages.with(at, |_, _| ())
    /// }
    /// let _: fn(&_, &_, &mut At<Top>) = f;
    /// ```
    pub mod the_kernels_lock_after_an_objects {}

    /// ```compile_fail,E0080
    /// use carrick_sync::*;
    /// fn f(at: &mut At<ObjectL>) {
    ///     let _: At<PagesL> = at.lend();
    /// }
    /// let _: fn(&mut At<ObjectL>) = f;
    /// ```
    /// From another level of the kernel's lock:
    /// ```
    /// use carrick_sync::*;
    /// fn f(at: &mut At<MembersL>) {
    ///     let _: At<PagesL> = at.lend();
    /// }
    /// let _: fn(&mut At<MembersL>) = f;
    /// ```
    pub mod an_objects_token_for_the_kernels_lock {}

    /// It knows who is the first in its line, and there is no order.
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// struct Row(u32);
    /// impl State for Row {
    ///     type Shared = ();
    ///     type Want = ();
    ///     type Got = ();
    ///     const NAME: &'static str = "a row";
    ///     const FIFO: bool = false;
    ///     const KNOWS_ITS_LINE: bool = true;
    ///     fn ready(&self, _: &(), _: &()) -> bool { self.0 > 0 }
    ///     fn take(&mut self, _: &(), _: &()) { self.0 -= 1 }
    /// }
    /// fn f() -> Gate<Row, ObjectL, Fake> { Gate::new(Row(0)) }
    /// let _: fn() -> _ = f;
    /// ```
    /// With an order:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// struct Row(u32);
    /// impl State for Row {
    ///     type Shared = ();
    ///     type Want = ();
    ///     type Got = ();
    ///     const NAME: &'static str = "a row";
    ///     const FIFO: bool = true;
    ///     const KNOWS_ITS_LINE: bool = true;
    ///     fn ready(&self, _: &(), _: &()) -> bool { self.0 > 0 }
    ///     fn take(&mut self, _: &(), _: &()) { self.0 -= 1 }
    /// }
    /// fn f() -> Gate<Row, ObjectL, Fake> { Gate::new(Row(0)) }
    /// let _: fn() -> _ = f;
    /// ```
    pub mod a_line_without_an_order {}

    /// Whoever leaves this queue lets nobody go. So nobody would look at the place beside it.
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// struct Row(u32);
    /// impl State for Row {
    ///     type Shared = ();
    ///     type Want = ();
    ///     type Got = ();
    ///     const NAME: &'static str = "a row";
    ///     const FIFO: bool = false;
    ///     const KNOWS_ITS_LINE: bool = false;
    ///     fn ready(&self, _: &(), _: &()) -> bool { self.0 > 0 }
    ///     fn take(&mut self, _: &(), _: &()) { self.0 -= 1 }
    /// }
    /// fn f(gate: &Gate<Row, ObjectL, Fake>, at: &mut At<Top>, me: &Current<Fake>) { gate.wait_beside(at, me, ()) }
    /// let _: fn(&_, &mut At<Top>, &_) = f;
    /// ```
    /// Beside one with an order:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// struct Row(u32);
    /// impl State for Row {
    ///     type Shared = ();
    ///     type Want = ();
    ///     type Got = ();
    ///     const NAME: &'static str = "a row";
    ///     const FIFO: bool = true;
    ///     const KNOWS_ITS_LINE: bool = false;
    ///     fn ready(&self, _: &(), _: &()) -> bool { self.0 > 0 }
    ///     fn take(&mut self, _: &(), _: &()) { self.0 -= 1 }
    /// }
    /// fn f(gate: &Gate<Row, ObjectL, Fake>, at: &mut At<Top>, me: &Current<Fake>) { gate.wait_beside(at, me, ()) }
    /// let _: fn(&_, &mut At<Top>, &_) = f;
    /// ```
    pub mod a_place_beside_no_order {}

    /// It counts who stands in its line. Whoever only looks never says that it comes, and would be counted as it goes.
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// struct Row(u32);
    /// impl State for Row {
    ///     type Shared = ();
    ///     type Want = ();
    ///     type Got = ();
    ///     const NAME: &'static str = "a row";
    ///     const FIFO: bool = true;
    ///     const KNOWS_ITS_LINE: bool = true;
    ///     fn ready(&self, _: &(), _: &()) -> bool { self.0 > 0 }
    ///     fn take(&mut self, _: &(), _: &()) { self.0 -= 1 }
    /// }
    /// fn f(gate: &Gate<Row, ObjectL, Fake>, at: &mut At<Top>) { _ = gate.try_now(at, &()) }
    /// let _: fn(&_, &mut At<Top>) = f;
    /// ```
    /// Nor does a plain wait:
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// struct Row(u32);
    /// impl State for Row {
    ///     type Shared = ();
    ///     type Want = ();
    ///     type Got = ();
    ///     const NAME: &'static str = "a row";
    ///     const FIFO: bool = true;
    ///     const KNOWS_ITS_LINE: bool = true;
    ///     fn ready(&self, _: &(), _: &()) -> bool { self.0 > 0 }
    ///     fn take(&mut self, _: &(), _: &()) { self.0 -= 1 }
    /// }
    /// fn f(gate: &Gate<Row, ObjectL, Fake>, at: &mut At<Top>, me: &Current<Fake>) { _ = gate.wait(at, me, (), Until::default()) }
    /// let _: fn(&_, &mut At<Top>, &_) = f;
    /// ```
    /// Nor one that no kill ends:
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// struct Row(u32);
    /// impl State for Row {
    ///     type Shared = ();
    ///     type Want = ();
    ///     type Got = ();
    ///     const NAME: &'static str = "a row";
    ///     const FIFO: bool = true;
    ///     const KNOWS_ITS_LINE: bool = true;
    ///     fn ready(&self, _: &(), _: &()) -> bool { self.0 > 0 }
    ///     fn take(&mut self, _: &(), _: &()) { self.0 -= 1 }
    /// }
    /// impl Prompt for Row {}
    /// fn f(gate: &Gate<Row, ObjectL, Fake>, at: &mut At<Top>, me: &Current<Fake>) { gate.wait_prompt(at, me, ()) }
    /// let _: fn(&_, &mut At<Top>, &_) = f;
    /// ```
    /// All three are there for a state that counts nobody:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// struct Row(u32);
    /// impl State for Row {
    ///     type Shared = ();
    ///     type Want = ();
    ///     type Got = ();
    ///     const NAME: &'static str = "a row";
    ///     const FIFO: bool = true;
    ///     const KNOWS_ITS_LINE: bool = false;
    ///     fn ready(&self, _: &(), _: &()) -> bool { self.0 > 0 }
    ///     fn take(&mut self, _: &(), _: &()) { self.0 -= 1 }
    /// }
    /// impl Prompt for Row {}
    /// fn f(gate: &Gate<Row, ObjectL, Fake>, at: &mut At<Top>, me: &Current<Fake>) { _ = gate.try_now(at, &()); _ = gate.wait(at, me, (), Until::default()); gate.wait_prompt(at, me, ()) }
    /// let _: fn(&_, &mut At<Top>, &_) = f;
    /// ```
    pub mod nobody_comes_without_a_word {}

    /// An object at a clock would hear that its time is over, and nobody would note that. A page with the time could be behind it then.
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_mem::Ref;
    /// use carrick_sync::*;
    /// struct Timer(Node<Clock, TimerL, Fake>);
    /// impl Timed for Timer {
    ///     type P = Fake;
    ///     type Ref = Ref<Self>;
    ///     fn owed(&self) -> Option<&Owed<Fake>> { None }
    ///     fn time_is_over(_: &Ref<Self>, _: &mut At<Drain>, _: Ticks) {}
    /// }
    /// fn f(clock: &Timers<Fake>, at: &mut At<Top>, timer: &Ref<Timer>) { clock.enrol(at, timer, |t: &Timer| &t.0, Ticks(1)) }
    /// let _: fn(&_, &mut At<Top>, &_) = f;
    /// ```
    /// Also if it looks once more before it waits:
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_mem::Ref;
    /// use carrick_sync::*;
    /// struct Timer(Node<Clock, TimerL, Fake>);
    /// impl Timed for Timer {
    ///     type P = Fake;
    ///     type Ref = Ref<Self>;
    ///     fn owed(&self) -> Option<&Owed<Fake>> { None }
    ///     fn time_is_over(_: &Ref<Self>, _: &mut At<Drain>, _: Ticks) {}
    /// }
    /// fn f(clock: &Timers<Fake>, at: &mut At<Top>, timer: &Ref<Timer>) { clock.enrol_if(at, timer, |t: &Timer| &t.0, Ticks(1), |_, _| true); }
    /// let _: fn(&_, &mut At<Top>, &_) = f;
    /// ```
    /// As a timer:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_mem::Ref;
    /// use carrick_sync::*;
    /// struct Timer(Node<Clock, TimerL, Fake>);
    /// impl Timed for Timer {
    ///     type P = Fake;
    ///     type Ref = Ref<Self>;
    ///     fn owed(&self) -> Option<&Owed<Fake>> { None }
    ///     fn time_is_over(_: &Ref<Self>, _: &mut At<Drain>, _: Ticks) {}
    /// }
    /// fn f(clock: &Timers<Fake>, at: &mut At<Top>, timer: &Ref<Timer>) { clock.enrol_timer(at, timer, |t: &Timer| &t.0, Ticks(1)) }
    /// let _: fn(&_, &mut At<Top>, &_) = f;
    /// ```
    pub mod an_object_at_a_clock_that_is_no_timer {}

    /// Nor does a thread wait at a clock.
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(clock: &Timers<Fake>, at: &mut At<Top>, me: &Current<Fake>) { _ = clock.wait(at, me, Ticks(1), Until::default()) }
    /// let _: fn(&_, &mut At<Top>, &_) = f;
    /// ```
    /// Or go on from one time to the next:
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// use std::ops::ControlFlow;
    /// fn f(clock: &Timers<Fake>, at: &mut At<Top>, me: &Current<Fake>) { _ = clock.wait_with_rearm(at, me, Until::default(), |_, _| Ok::<_, ()>(Ticks(1)), |_, why| ControlFlow::Break(why)) }
    /// let _: fn(&_, &mut At<Top>, &_) = f;
    /// ```
    /// Or have it as one of several things:
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(clock: &Timers<Fake>, at: &mut At<Top>, me: &Current<Fake>) { _ = Watch::new(clock, me, Ticks(1)) }
    /// let _: fn(&_, &mut At<Top>, &_) = f;
    /// ```
    /// Or ask it:
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(clock: &Timers<Fake>, at: &mut At<Top>, me: &Current<Fake>) { _ = clock.try_now(at, &Ticks(1)) }
    /// let _: fn(&_, &mut At<Top>, &_) = f;
    /// ```
    /// It has a deadline, wherever it waits:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// use std::ops::ControlFlow;
    /// struct Row(u32);
    /// impl State for Row {
    ///     type Shared = ();
    ///     type Want = ();
    ///     type Got = ();
    ///     const NAME: &'static str = "a row";
    ///     const FIFO: bool = false;
    ///     fn ready(&self, _: &(), _: &()) -> bool { self.0 > 0 }
    ///     fn take(&mut self, _: &(), _: &()) { self.0 -= 1 }
    /// }
    /// fn f(row: &Gate<Row, ObjectL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     let until = Until { deadline: Some(Ticks(1)), ..Until::default() };
    ///     _ = row.wait(at, me, (), until);
    ///     _ = row.wait_with_rearm(at, me, Until::default(), |_, _| Ok::<_, ()>(()), |_, why| ControlFlow::Break(why));
    ///     _ = Watch::new(row, me, ());
    ///     _ = row.try_now(at, &())
    /// }
    /// let _: fn(&_, &mut At<Top>, &_) = f;
    /// ```
    pub mod a_thread_at_a_clock {}

    /// ```compile_fail,E0277
    /// use carrick_kernel::WallWaiters;
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// use carrick_wire::WallVersion;
    /// fn f(a: &Gate<WallWaiters, ObjectL, Fake>, b: &Gate<WallWaiters, PagesL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     a.with(at, |_, at| b.wait(at, me, WallVersion(0), Until::default()).is_ok());
    /// }
    /// let _: fn(&_, &_, &mut At<Top>, &Current<Fake>) = f;
    /// ```
    /// First one, then the other:
    /// ```
    /// use carrick_kernel::WallWaiters;
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// use carrick_wire::WallVersion;
    /// fn f(a: &Gate<WallWaiters, ObjectL, Fake>, b: &Gate<WallWaiters, PagesL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     a.with(at, |_, at| ());
    ///     b.wait(at, me, WallVersion(0), Until::default()).is_ok();
    /// }
    /// let _: fn(&_, &_, &mut At<Top>, &Current<Fake>) = f;
    /// ```
    pub mod sleep_under_a_spinlock {}

    /// ```compile_fail,E0277
    /// use carrick_ladder::{Thing, fake_cpu::Fake};
    /// use carrick_mem::{Pool, Ref};
    /// use carrick_sync::*;
    /// fn f(gate: &Gate<Clock, ObjectL, Fake>, pool: &'static Pool<Thing>, at: &mut At<Top>) {
    ///     gate.with(at, |_, at| Ref::new(at, pool, Thing).is_ok());
    /// }
    /// ```
    /// Allocated before the lock:
    /// ```
    /// use carrick_ladder::{Thing, fake_cpu::Fake};
    /// use carrick_mem::{Pool, Ref};
    /// use carrick_sync::*;
    /// fn f(gate: &Gate<Clock, ObjectL, Fake>, pool: &'static Pool<Thing>, at: &mut At<Top>) {
    ///     let new = Ref::new(at, pool, Thing);
    ///     gate.with(at, |_, at| new.is_ok());
    /// }
    /// let _: fn(&_, &'static _, &mut At<Top>) = f;
    /// ```
    pub mod allocate_under_a_spinlock {}

    /// Whoever finds no memory looks through the lists of all spaces for pages that nobody has used. With one of them, nobody could.
    /// ```compile_fail,E0277
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_mem::Frames;
    /// use carrick_sync::*;
    /// fn f(layout: &RwMutex<u32, LayoutL, Fake>, frames: &Frames<Fake>, at: &mut At<ChangeL>, me: &Current<Fake>) {
    ///     layout.write(at, me, |_, at| frames.take(at).is_ok());
    /// }
    /// ```
    /// Before it:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_mem::Frames;
    /// use carrick_sync::*;
    /// fn f(layout: &RwMutex<u32, LayoutL, Fake>, frames: &Frames<Fake>, at: &mut At<ChangeL>, me: &Current<Fake>) {
    ///     let new = frames.take(at);
    ///     layout.write(at, me, |_, _| new.is_ok());
    /// }
    /// let _: fn(&_, &_, &mut At<ChangeL>, &Current<Fake>) = f;
    /// ```
    pub mod allocate_under_the_layout_lock {}

    /// ```compile_fail,E0061
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_kernel::{Loan, OldSpace};
    /// use carrick_mem::Shootdown;
    /// use carrick_sync::*;
    /// fn f(pages: &mut Shootdown<Fake>, space: OldSpace<Fake>, loan: Loan<Fake>, at: &mut At<Top>) {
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
    /// fn f(pages: &mut Shootdown<Fake>, space: OldSpace<Fake>, loan: Loan<Fake>, at: &mut At<Top>) {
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
    /// use carrick_kernel::WallWaiters;
    /// use carrick_ladder::{fake_cpu::Fake, toy::Refusal};
    /// use carrick_sync::*;
    /// use carrick_wire::WallVersion;
    /// fn f(gate: &Gate<WallWaiters, ObjectL, Fake>, at: &mut At<Top>, me: &Current<Fake>) -> Result<(), Refusal> {
    ///     Ok(gate.wait(at, me, WallVersion(0), Until::default())?)
    /// }
    /// ```
    /// Only as itself:
    /// ```
    /// use carrick_kernel::WallWaiters;
    /// use carrick_ladder::{fake_cpu::Fake, toy::Refusal};
    /// use carrick_sync::*;
    /// use carrick_wire::WallVersion;
    /// fn f(gate: &Gate<WallWaiters, ObjectL, Fake>, at: &mut At<Top>, me: &Current<Fake>) -> Result<(), Ended> {
    ///     Ok(gate.wait(at, me, WallVersion(0), Until::default())?)
    /// }
    /// ```
    pub mod ended_into_an_error_code {}

    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(a: &Gate<Clock, ObjectL, Fake>, b: &Gate<Clock, ObjectL, Fake>, at: &mut At<Top>) {
    ///     a.with(at, |_, at| b.with(at, |_, _| ()))
    /// }
    /// let _: fn(&_, &_, &mut At<Top>) = f;
    /// ```
    /// One after the other:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(a: &Gate<Clock, ObjectL, Fake>, b: &Gate<Clock, ObjectL, Fake>, at: &mut At<Top>) {
    ///     a.with(at, |_, at| ());
    ///     b.with(at, |_, _| ())
    /// }
    /// let _: fn(&_, &_, &mut At<Top>) = f;
    /// ```
    pub mod two_locks_of_one_level {}

    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(members: &Gate<Clock, MembersL, Fake>, pages: &Gate<Clock, PagesL, Fake>, at: &mut At<Top>) {
    ///     pages.with(at, |_, at| members.with(&mut at.lend::<Drain>(), |_, _| ()))
    /// }
    /// let _: fn(&_, &_, &mut At<Top>) = f;
    /// ```
    /// Lent as a later level:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(members: &Gate<Clock, MembersL, Fake>, pages: &Gate<Clock, PagesL, Fake>, at: &mut At<Top>) {
    ///     members.with(at, |_, at| pages.with(&mut at.lend::<Rank<70>>(), |_, _| ()))
    /// }
    /// let _: fn(&_, &_, &mut At<Top>) = f;
    /// ```
    pub mod a_token_lent_as_an_earlier_level {}

    /// Under one kernel lock, `pages` would think that the lock was held.
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(pages: &Gate<Clock, PagesL, Fake>, at: &mut At<Top>) {
    ///     pages.with(&mut at.lend::<ObjectL>(), |_, _| ())
    /// }
    /// let _: fn(&_, &mut At<Top>) = f;
    /// ```
    /// Lent as a level that holds no spinlock either:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(pages: &Gate<Clock, PagesL, Fake>, at: &mut At<Top>) {
    ///     pages.with(&mut at.lend::<Drain>(), |_, _| ())
    /// }
    /// let _: fn(&_, &mut At<Top>) = f;
    /// ```
    pub mod a_token_that_claims_a_spinlock {}

    /// ```compile_fail,E0277
    /// use carrick_kernel::WallWaiters;
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// use carrick_wire::WallVersion;
    /// fn f(layout: &RwMutex<u32, LayoutL, Fake>, gate: &Gate<WallWaiters, PagesL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     layout.read(at, me, |_, at| gate.wait(at, me, WallVersion(0), Until::default()).is_ok());
    /// }
    /// ```
    /// It may wait for something prompt, such as another lock of this kind:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(layout: &RwMutex<u32, LayoutL, Fake>, at: &mut At<SizeL>, me: &Current<Fake>) {
    ///     layout.read(at, me, |_, _| ());
    /// }
    /// let _: fn(&_, &mut At<SizeL>, &Current<Fake>) = f;
    /// ```
    pub mod wait_for_ever_under_the_layout_lock {}

    /// The host may take long to bring a part of an image, and it does that on this CPU. So nobody asks who has a lock, not even one
    /// under which a thread may sleep.
    /// ```compile_fail,E0308
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_mem::ImageBytes;
    /// use carrick_sync::*;
    /// use carrick_wire::image::FileBytes;
    /// fn f(image: ImageBytes, file: FileBytes, lock: &Mutex<u32, NameL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     let _ = lock.with(at, me, Until::default(), |_, at| image.wanted_soon::<Fake>(at, file, 0, 1));
    /// }
    /// ```
    /// Before it has the lock:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_mem::ImageBytes;
    /// use carrick_sync::*;
    /// use carrick_wire::image::FileBytes;
    /// fn f(image: ImageBytes, file: FileBytes, lock: &Mutex<u32, NameL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     image.wanted_soon::<Fake>(at, file, 0, 1);
    ///     let _ = lock.with(at, me, Until::default(), |_, _| ());
    /// }
    /// let _: fn(_, _, &_, &mut At<Top>, &Current<Fake>) = f;
    /// ```
    pub mod a_request_for_an_image_under_a_lock {}

    /// ```compile_fail,E0277
    /// use carrick_kernel::WallWaiters;
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// use carrick_wire::WallVersion;
    /// fn f(gate: &Gate<WallWaiters, ObjectL, Fake>, at: &mut At<Drain>, me: &Current<Fake>) {
    ///     gate.wait(at, me, WallVersion(0), Until::default()).is_ok();
    /// }
    /// ```
    /// It may look:
    /// ```
    /// use carrick_kernel::WallWaiters;
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// use carrick_wire::WallVersion;
    /// fn f(gate: &Gate<WallWaiters, ObjectL, Fake>, at: &mut At<Drain>) {
    ///     gate.try_now(at, &WallVersion(0)).is_some();
    /// }
    /// let _: fn(&_, &mut At<Drain>) = f;
    /// ```
    pub mod sleep_at_a_drain_point {}

    /// The thread may wake on another CPU.
    /// ```compile_fail,E0499
    /// use carrick_kernel::{Cx, ThisCpu, WallWaiters};
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// use carrick_wire::WallVersion;
    /// fn f(gate: &Gate<WallWaiters, ObjectL, Fake>, cx: &mut Cx<Fake>) {
    ///     let (cpu, _) = ThisCpu::<Fake>::here(&mut cx.at);
    ///     gate.wait(&mut cx.at, &cx.me, WallVersion(0), Until::default()).is_ok();
    ///     cpu.host.ring();
    /// }
    /// ```
    /// Used before the wait:
    /// ```
    /// use carrick_kernel::{Cx, ThisCpu, WallWaiters};
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// use carrick_wire::WallVersion;
    /// fn f(gate: &Gate<WallWaiters, ObjectL, Fake>, cx: &mut Cx<Fake>) {
    ///     let (cpu, _) = ThisCpu::<Fake>::here(&mut cx.at);
    ///     cpu.host.ring();
    ///     gate.wait(&mut cx.at, &cx.me, WallVersion(0), Until::default()).is_ok();
    /// }
    /// let _: fn(&_, &mut Cx<Fake>) = f;
    /// ```
    pub mod this_cpu_kept_across_a_wait {}

    /// A gate:
    /// ```compile_fail,E0277
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(gate: &Gate<Clock, PositionL, Fake>) {}
    /// ```
    /// Any other spinlock:
    /// ```compile_fail,E0277
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(lock: &Locked<u32, LayoutL, Fake>) {}
    /// ```
    /// A level that isn't in the list:
    /// ```compile_fail,E0277
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(gate: &Gate<Clock, Rank<61>, Fake>) {}
    /// ```
    /// Each kind of lock at a level of its own kind:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(gate: &Gate<Clock, ObjectL, Fake>, lock: &Locked<u32, HeapL, Fake>) {}
    /// fn g(position: &Mutex<u64, PositionL, Fake>, layout: &RwMutex<u32, LayoutL, Fake>) {}
    /// ```
    pub mod a_spinlock_at_a_level_that_may_sleep {}

    /// To put a thread to sleep:
    /// ```compile_fail,E0133
    /// use carrick_kernel::Cx;
    /// use carrick_mem::Sys;
    /// use carrick_sync::Platform;
    /// fn f<S: Sys>(cx: &mut Cx<S>) {
    ///     S::switch_away(cx.me.word().seat(), &mut cx.at, || true)
    /// }
    /// ```
    /// To run it, perhaps on two CPUs:
    /// ```compile_fail,E0133
    /// use carrick_kernel::Cx;
    /// use carrick_mem::Sys;
    /// use carrick_sync::Platform;
    /// fn f<S: Sys>(cx: &mut Cx<S>) {
    ///     S::queue(cx.me.word().seat(), &mut cx.at.lend())
    /// }
    /// ```
    /// To keep one CPU's list:
    /// ```compile_fail,E0133
    /// use carrick_mem::Sys;
    /// use carrick_sync::*;
    /// fn f<S: Sys>(at: &mut At<Drain>) {
    ///     S::drain_list(|list| list.run(at));
    /// }
    /// ```
    /// To take the kernel's lock with no token:
    /// ```compile_fail,E0133
    /// use carrick_mem::Sys;
    /// use carrick_sync::*;
    /// fn f<S: Sys>() {
    ///     S::Lock::<HeapL>::new().hold(|| ())
    /// }
    /// ```
    /// To take any spinlock with no token:
    /// ```compile_fail,E0133
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::SpinLock;
    /// fn f(lock: &SpinLock<Fake>) {
    ///     lock.hold_with(|_| (), || ())
    /// }
    /// ```
    /// Whoever implements it can, and has to say why:
    /// ```
    /// use carrick_kernel::Cx;
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_mem::Sys;
    /// use carrick_sync::*;
    /// unsafe fn f<S: Sys>(cx: &mut Cx<S>, lock: &SpinLock<Fake>) {
    ///     unsafe {
    ///         S::switch_away(cx.me.word().seat(), &mut cx.at, || true);
    ///         S::queue(cx.me.word().seat(), &mut cx.at.lend());
    ///         S::drain_list(|list| list.run(&mut cx.at.lend()));
    ///         S::Lock::<HeapL>::new().hold(|| ());
    ///         lock.hold_with(|_| (), || ())
    ///     }
    /// }
    /// ```
    pub mod a_way_round_the_gates {}

    /// ```compile_fail,E0451
    /// use carrick_arch::*;
    /// fn f<A: Arch>(entry: extern "C" fn(usize) -> !) {
    ///     let mut stack = KernelStack { lowest: std::ptr::NonNull::dangling() };
    ///     A::prepare_stack(&mut stack, entry, 0);
    /// }
    /// ```
    /// From where they are kept:
    /// ```
    /// use carrick_arch::*;
    /// use carrick_mem::{TakeError, Sys};
    /// use carrick_sync::{At, Top};
    /// fn f<S: Sys>(at: &mut At<Top>, entry: extern "C" fn(usize) -> !) -> Result<(), TakeError> {
    ///     let mut stack = S::memory().stacks.take(at)?;
    ///     S::A::prepare_stack(&mut stack, entry, 0);
    ///     Ok(())
    /// }
    /// ```
    pub mod a_kernel_stack_from_nowhere {}

    /// [`ThisCpu::here`](carrick_kernel::ThisCpu::here) follows this pointer.
    /// ```compile_fail,E0616
    /// use carrick_arch::Arch;
    /// fn f<A: Arch>() {
    ///     A::cpu().kernel.store(std::ptr::dangling_mut(), std::sync::atomic::Ordering::Relaxed)
    /// }
    /// ```
    /// ```compile_fail,E0133
    /// use carrick_arch::Arch;
    /// fn f<A: Arch>() {
    ///     A::cpu().set_kernel(std::ptr::dangling_mut())
    /// }
    /// ```
    /// Anybody may read it:
    /// ```
    /// use carrick_arch::Arch;
    /// fn f<A: Arch>() {
    ///     A::cpu().kernel().is_null();
    /// }
    /// ```
    pub mod this_cpus_record_replaced {}

    /// ```compile_fail,E0597
    /// use carrick_ladder::{Thing, fake_cpu::Fake};
    /// use carrick_mem::{TakeError, Pool, Ref};
    /// use carrick_sync::{At, Top};
    /// fn f(at: &mut At<Top>) -> Result<Ref<Thing>, TakeError> {
    ///     let pool = Pool::new::<Fake>();
    ///     Ref::new(at, &pool, Thing)
    /// }
    /// ```
    /// Kept for as long as the machine runs:
    /// ```
    /// use carrick_ladder::{Thing, fake_cpu::Fake};
    /// use carrick_mem::{TakeError, Pool, Ref, Sys};
    /// use carrick_sync::{At, Top};
    /// fn f(at: &mut At<Top>) -> Result<Ref<Thing>, TakeError> {
    ///     let pool = Fake::memory().keep(at, Pool::new::<Fake>())?;
    ///     Ref::new(at, pool, Thing)
    /// }
    /// ```
    pub mod a_ref_outlives_its_pool {}

    /// ```compile_fail,E0277
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_mem::Shootdown;
    /// use carrick_sync::*;
    /// fn f(gate: &Gate<Clock, HeapL, Fake>, pages: &mut Shootdown<Fake>, at: &mut At<Top>) {
    ///     gate.with(at, |_, at| pages.release(at))
    /// }
    /// ```
    /// Under a lock that may sleep:
    /// ```
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_mem::Shootdown;
    /// use carrick_sync::*;
    /// fn f(layout: &RwMutex<u32, LayoutL, Fake>, pages: &mut Shootdown<Fake>, at: &mut At<Top>, me: &Current<Fake>) {
    ///     layout.write(at, me, |_, at| pages.release(at))
    /// }
    /// let _: fn(&_, &mut Shootdown<Fake>, &mut At<Top>, &Current<Fake>) = f;
    /// ```
    pub mod a_flush_under_a_spinlock {}

    /// Each of these takes a lock that comes before `HeapL`. To end a process:
    /// ```compile_fail,E0080
    /// use carrick_kernel::{Kill, Process};
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(at: &mut At<HeapL>, process: &Process<Fake>) {
    ///     process.end(at, Kill::Asked)
    /// }
    /// let _: fn(&mut At<HeapL>, &_) = f;
    /// ```
    /// To give back a vfork parent's space:
    /// ```compile_fail,E0080
    /// use carrick_kernel::Loan;
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(at: &mut At<HeapL>, loan: Loan<Fake>) {
    ///     loan.release(at)
    /// }
    /// let _: fn(&mut At<HeapL>, _) = f;
    /// ```
    /// To move a clock on:
    /// ```compile_fail,E0080
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(at: &mut At<HeapL>) {
    ///     let _ = Fake::clock().tick(at, Ticks(1));
    /// }
    /// let _: fn(&mut At<HeapL>) = f;
    /// ```
    /// Before `HeapL`, or at a drain point:
    /// ```
    /// use carrick_kernel::{Kill, Loan, Process};
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(at: &mut At<SignalsL>, process: &Process<Fake>, loan: Loan<Fake>) {
    ///     process.end(at, Kill::Asked);
    ///     loan.release(at);
    ///     let _ = Fake::clock().tick(at, Ticks(1));
    /// }
    /// let _: fn(&mut At<SignalsL>, &_, _) = f;
    /// ```
    /// `Thread::post` builds under any level, including `HeapL` (with no spinlock held it queues
    /// the thread under the run queue's lock; under a spinlock, queueing waits until it opens):
    /// ```
    /// use carrick_kernel::Thread;
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f<H: Level>(at: &mut At<H>, thread: &Thread<Fake>, bit: Alert) {
    ///     thread.post(at, bit)
    /// }
    /// fn g(at: &mut At<HeapL>, thread: &Thread<Fake>, bit: Alert) {
    ///     thread.post(at, bit)
    /// }
    /// let _: fn(&mut At<HeapL>, &_, Alert) = f::<HeapL>;
    /// let _: fn(&mut At<HeapL>, &_, Alert) = g;
    /// ```
    pub mod a_lock_inside_a_call {}

    /// ```compile_fail,E0382
    /// use carrick_kernel::ForkReady;
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(at: &mut At<FamilyL>, ready: ForkReady<Fake>) {
    ///     ready.commit(at, |_| Ok::<_, Killed>(())).is_ok();
    ///     ready.commit(at, |_| Ok::<_, Killed>(())).is_ok();
    /// }
    /// let _: fn(&mut At<FamilyL>, ForkReady<Fake>) = f;
    /// ```
    /// Once, or never:
    /// ```
    /// use carrick_kernel::ForkReady;
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(at: &mut At<FamilyL>, ready: ForkReady<Fake>, other: ForkReady<Fake>) {
    ///     ready.commit(at, |_| Ok::<_, Killed>(())).is_ok();
    ///     drop(other);
    /// }
    /// let _: fn(&mut At<FamilyL>, ForkReady<Fake>, ForkReady<Fake>) = f;
    /// ```
    pub mod a_child_committed_twice {}

    /// Has the family heard something that this child would miss? A caller that never looks:
    /// ```compile_fail,E0061
    /// use carrick_kernel::{ForkReady, Forked};
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(at: &mut At<FamilyL>, ready: ForkReady<Fake>) -> Result<Forked<Fake>, Killed> {
    ///     ready.commit(at)
    /// }
    /// let _: fn(&mut At<FamilyL>, ForkReady<Fake>) -> _ = f;
    /// ```
    /// One that looks once the child is there already:
    /// ```compile_fail,E0061
    /// use carrick_kernel::{ForkReady, Forked, WallWaiters};
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// use carrick_wire::WallVersion;
    /// fn f(at: &mut At<FamilyL>, ready: ForkReady<Fake>, news: &Gate<WallWaiters, SignalsL, Fake>) -> Result<Option<Forked<Fake>>, Killed> {
    ///     let child = ready.commit(at)?;
    ///     Ok(news.try_now(at, &WallVersion(0)).is_none().then_some(child))
    /// }
    /// let _: fn(&mut At<FamilyL>, ForkReady<Fake>, &_) -> _ = f;
    /// ```
    /// The commit runs the look, and before anything else:
    /// ```
    /// use carrick_kernel::{ForkReady, Forked, WallWaiters};
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// use carrick_wire::WallVersion;
    /// enum Early { Again, Dying }
    /// impl From<Killed> for Early {
    ///     fn from(_: Killed) -> Early { Early::Dying }
    /// }
    /// fn f(at: &mut At<FamilyL>, ready: ForkReady<Fake>, news: &Gate<WallWaiters, SignalsL, Fake>) -> Result<Forked<Fake>, Early> {
    ///     ready.commit(at, |at| match news.try_now(at, &WallVersion(0)) {
    ///         None => Ok(()),
    ///         Some(_) => Err(Early::Again),
    ///     })
    /// }
    /// let _: fn(&mut At<FamilyL>, ForkReady<Fake>, &_) -> _ = f;
    /// ```
    pub mod a_child_committed_without_a_look {}

    /// It ends each of them, and so it takes this lock itself. And it goes from portion to portion, which any lock
    /// would turn into one long hold.
    /// ```compile_fail,E0308
    /// use carrick_kernel::{Container, Kill};
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(at: &mut At<MembersL>, container: &Container<Fake>) {
    ///     container.end(at, Kill::Asked)
    /// }
    /// let _: fn(&mut At<MembersL>, &_) = f;
    /// ```
    /// With no lock:
    /// ```
    /// use carrick_kernel::{Container, Kill};
    /// use carrick_ladder::fake_cpu::Fake;
    /// use carrick_sync::*;
    /// fn f(at: &mut At<Top>, container: &Container<Fake>) {
    ///     container.end(at, Kill::Asked)
    /// }
    /// let _: fn(&mut At<Top>, &_) = f;
    /// ```
    pub mod a_container_ended_under_its_members {}
}

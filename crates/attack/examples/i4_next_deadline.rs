// What `idle` must pass to `Arch::alarm`.
use carrick_arch::*; use carrick_sync::*; use carrick_mem::Sys; use carrick_ladder::fake_cpu::Fake;
fn set_alarm<S: Sys>(timers: &Timers<S>, at: &mut At<Drain>) {
    let next = timers.with(at, |clock: &mut Clock, _| clock.earliest());
    S::A::alarm(next);
}
fn main(){ let _: fn(&_, &mut At<Drain>) = set_alarm::<Fake>; }

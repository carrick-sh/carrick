//! Scratch only: the rows of `kernel/memory_tests.rs` that need no page tables, on the fake CPU.
#![cfg(target_os = "linux")]
#[path = "../kernel/memory_tests.rs"]
mod memory_tests;
/// These need page tables.
mod space_tests {
    macro_rules! none { ($($n:ident)*) => { $(pub fn $n(_: &mut crate::start::Cx) { unreachable!() })* } }
    none!(a_right_goes_everywhere a_change_costs_one_flush a_right_that_is_added_works_at_once
        a_space_gives_back_every_frame a_transfer_stops_at_a_hole a_copy_carries_on_where_it_stopped
        control_copy_into_another_space what_a_space_refuses code_runs_once_it_may
        code_runs_whichever_way_it_comes);
}
mod start {
    use carrick_arch::{Arch, CpuId, Frame, PAGE};
    use carrick_bare::Shared;
    use carrick_ladder::one_each::{Cpu, OneEach, OwnSeat, own_errands};
    use carrick_sync::{At, Current, Top, Word};
    use std::{ops::Range, sync::atomic::{AtomicU32, Ordering::*}};
    pub struct Cx {
        pub at: At<'static, Top>,
        pub me: Current<'static, OneEach>,
        pub cpu: CpuId,
        pub cpus: u32,
        pub shared: &'static Shared,
        pub free: Range<Frame>,
        chance: u64,
    }
    impl Cx {
        pub fn new(cpu: CpuId, cpus: u32, shared: &'static Shared, ram: u64) -> Cx {
            let word: &'static Word<OneEach> = Box::leak(Box::new(Word::new(OwnSeat::default())));
            let base = carrick_machine::RAM_BASE.0 / PAGE as u64;
            Cx { at: unsafe { At::enter() }, me: unsafe { Current::new(word) }, cpu, cpus, shared,
                free: Frame(base)..Frame(base + ram / PAGE as u64 - 212),
                chance: Cpu::now().0 << 8 | u64::from(cpu.0) | 1 << 63 }
        }
        pub fn rounds(&self) -> u32 { self.shared.rounds.load(Relaxed) }
        pub fn round_done(&self) { self.shared.done[self.cpu.0 as usize].fetch_add(1, Release); }
        pub fn below(&mut self, n: usize) -> usize {
            self.chance ^= self.chance << 13; self.chance ^= self.chance >> 7; self.chance ^= self.chance << 17;
            (self.chance % n as u64) as usize
        }
        pub fn drain(&mut self) { own_errands(&mut self.at.lend()) }
        pub fn meet(&self) {
            static CAME: AtomicU32 = AtomicU32::new(0);
            let ticket = CAME.fetch_add(1, AcqRel);
            let all = (ticket / self.cpus + 1) * self.cpus;
            while CAME.load(Acquire) < all { std::thread::yield_now() }
        }
    }
}
use carrick_bare::Shared;
use carrick_ladder::{alone::{alone, stops}, fake_cpu::{Fake, Setup}, kernels::MEMORY, one_each::own_errands};
use std::sync::atomic::Ordering::Relaxed;
const RAM: u64 = 64 << 20;
fn run(test: &str, rounds: u32) {
    let shared: &'static Shared = Box::leak(Box::new(unsafe { std::mem::zeroed() }));
    let n = MEMORY.iter().position(|t| t.name == test).unwrap();
    shared.test.store(n as u32, Relaxed);
    shared.rounds.store(rounds, Relaxed);
    let cpus = 2;
    Fake::run(Setup { cpus, ram: RAM, drain: own_errands }, |cpu, _, _| {
        let mut cx = start::Cx::new(cpu, cpus, shared, RAM);
        cx.meet();
        memory_tests::run(&mut cx);
        cx.drain();
        cx.meet();
    });
    for cpu in 0..2 { assert!(shared.done[cpu].load(Relaxed) >= rounds) }
}
macro_rules! rows { ($($n:ident $r:literal;)*) => { $(#[test] fn $n() { alone(stringify!($n), || run(stringify!($n), $r)) })* } }
rows! {
    freed_frames_are_never_read 5000;
    a_frame_that_claims_to_be_free 100;
    stacks_are_reused 2000;
    neighbouring_frames_or_no_memory 500;
    the_last_ref_ends_at_a_drain_point 2000;
    collections_keep_what_they_hold 5;
}
macro_rules! controls { ($($n:ident $w:literal;)*) => { $(#[test] fn $n() { stops(stringify!($n), $w, || run(stringify!($n), 1)) })* } }
controls! {
    control_written_after_it_was_freed "wrote to memory after it was given back";
    control_link_written_after_it_was_freed "wrote to memory after it was given back";
    control_piece_written_after_it_was_freed "wrote to memory after it was given back";
    control_frame_given_back_twice "came back that wasn't out";
}

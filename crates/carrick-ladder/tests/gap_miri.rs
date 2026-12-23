//! Scratch only: whoever drops the last count sees what the others did before they dropped theirs.
use carrick_arch::CpuId;
use carrick_ladder::{alone::alone, fake_cpu::{Fake, FakeCpu, Setup}, one_each::own_errands};
use carrick_mem::{Counted, Pool, Pooled, Ref, Sys};
use carrick_arch::Arch;
use carrick_sync::{At, Drain};
use std::{cell::UnsafeCell, sync::{LazyLock, Mutex, atomic::{AtomicU32, Ordering::*}}, thread};

struct Notes(UnsafeCell<[u32; 2]>);
// SAFETY: each CPU writes its own half, and whoever ends it has it alone.
unsafe impl Sync for Notes {}
static ENDED: AtomicU32 = AtomicU32::new(0);
impl Pooled for Notes {
    fn last(&mut self, _: &mut At<'_, Drain>) {
        assert_eq!(*self.0.get_mut(), [1, 1], "the last one missed what another did");
        ENDED.fetch_add(1, Relaxed);
    }
}
static POOL: LazyLock<Pool<Notes>> = LazyLock::new(Pool::new::<Fake>);
const ROUNDS: u32 = if cfg!(miri) { 20 } else { 2_000 };

#[test]
fn the_last_ref_sees_what_the_others_did() {
    static SHELF: Mutex<Option<Ref<Notes>>> = Mutex::new(None);
    alone("the_last_ref_sees_what_the_others_did", || {
        Fake::run(Setup { cpus: 2, ram: 2 << 20, drain: own_errands }, |cpu, at, _| {
            for round in 0..ROUNDS {
                let mine = if cpu == CpuId(0) {
                    let new = Ref::new(at, &POOL, Notes(UnsafeCell::new([0; 2]))).ok().expect("room");
                    *SHELF.lock().unwrap() = Some(new.clone());
                    new
                } else {
                    loop {
                        if let Some(its) = SHELF.lock().unwrap().take() { break its }
                        thread::yield_now()
                    }
                };
                // SAFETY: this CPU's own half.
                unsafe { (&raw mut (*mine.0.get())[cpu.0 as usize]).write(1) }
                // Under no lock: a lock would order the two.
                drop(mine);
                own_errands(&mut at.lend());
                while ENDED.load(Relaxed) <= round { thread::yield_now() }
            }
        });
    })
}
#[test]
fn the_last_count_on_a_frame_sees_what_the_others_did() {
    static SHELF: Mutex<Option<Counted<Fake>>> = Mutex::new(None);
    alone("the_last_count_on_a_frame_sees_what_the_others_did", || {
        Fake::run(Setup { cpus: 2, ram: 2 << 20, drain: own_errands }, |cpu, at, _| {
            for _ in 0..ROUNDS {
                let mine = if cpu == CpuId(0) {
                    let new = Fake::memory().frames.take(at).expect("room");
                    while SHELF.lock().unwrap().is_some() { thread::yield_now() }
                    *SHELF.lock().unwrap() = Some(new.clone());
                    new
                } else {
                    loop {
                        if let Some(its) = SHELF.lock().unwrap().take() { break its }
                        thread::yield_now()
                    }
                };
                let words = FakeCpu::window(mine.frame()).cast::<u64>();
                // SAFETY: this CPU's own word of the frame.
                unsafe { words.add(100 + cpu.0 as usize).write(7) }
                drop(mine);
                own_errands(&mut at.lend());
            }
        });
    })
}
#[test]
fn a_lock_around_the_drop_hides_it() {
    static SHELF: Mutex<Option<Ref<Notes>>> = Mutex::new(None);
    alone("a_lock_around_the_drop_hides_it", || {
        Fake::run(Setup { cpus: 2, ram: 2 << 20, drain: own_errands }, |cpu, at, _| {
            for round in 0..ROUNDS {
                let mine = if cpu == CpuId(0) {
                    let new = Ref::new(at, &POOL, Notes(UnsafeCell::new([0; 2]))).ok().expect("room");
                    *SHELF.lock().unwrap() = Some(new.clone());
                    new
                } else {
                    loop {
                        if let Some(its) = SHELF.lock().unwrap().take() { break its }
                        thread::yield_now()
                    }
                };
                // SAFETY: this CPU's own half.
                unsafe { (&raw mut (*mine.0.get())[cpu.0 as usize]).write(1) }
                static LOCK: Mutex<()> = Mutex::new(());
                let its = LOCK.lock().unwrap();
                drop(mine);
                drop(its);
                own_errands(&mut at.lend());
                while ENDED.load(Relaxed) <= round { thread::yield_now() }
            }
        });
    })
}

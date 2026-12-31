//! Whoever lets go of something last sees what the others did with it. In an ordinary run it always does, so
//! CI also runs these under Miri. The rows on real CPUs can't show it either: there a lock is around the last
//! drop, and that orders the CPUs by itself.
use carrick_arch::{Arch, CpuId};
use carrick_bare::{Comes, Meeting, Stays};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, FakeCpu, Setup},
    one_each::own_errands,
};
use carrick_mem::{Counted, Pool, Pooled, Ref, Sys};
use carrick_sync::{At, Drain, Top};
use std::{
    cell::UnsafeCell,
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicU32, Ordering::Relaxed},
    },
    thread,
};

const ROUNDS: u32 = if cfg!(miri) { 20 } else { 2_000 };
const SETUP: Setup = Setup {
    cpus: 2,
    ram: 2 << 20,
    drain: own_errands,
};

/// CPU 0 makes something with two counts, and each CPU gets one of them.
fn each_gets_one<T>(cpu: CpuId, shelf: &Mutex<Option<T>>, new: impl FnOnce() -> [T; 2]) -> T {
    if cpu != CpuId(0) {
        loop {
            if let Some(its) = shelf.lock().unwrap().take() {
                return its;
            }
            thread::yield_now()
        }
    }
    let [new, theirs] = new();
    while shelf.lock().unwrap().is_some() {
        thread::yield_now()
    }
    *shelf.lock().unwrap() = Some(theirs);
    new
}

/// In each round CPU 0 makes something, and both CPUs have a count on it. Each does `with` it what it likes,
/// and lets go under no lock, at the same moment as the other.
fn both_let_go<T: Send>(
    new: impl Fn(&mut At<'_, Top>) -> [T; 2] + Sync,
    with: impl Fn(CpuId, &T) + Sync,
    after: impl Fn(u32) + Sync,
) {
    let shelf = Mutex::new(None);
    // It orders nothing. Or whoever lets go last would see what the other did with it because of that.
    let both = Meeting::new("both let go of it at the same moment");
    Fake::run(SETUP, |cpu, at, _| {
        let mut stays = (cpu == CpuId(0)).then(|| both.stays(ROUNDS));
        let mut comes = (cpu != CpuId(0)).then(|| both.comes(ROUNDS));
        for round in 0..ROUNDS {
            let mine = each_gets_one(cpu, &shelf, || new(at));
            with(cpu, &mine);
            stays.iter_mut().for_each(Stays::stay);
            comes.iter_mut().for_each(Comes::come);
            drop(mine);
            own_errands(&mut at.lend());
            after(round)
        }
    });
}

/// Each CPU writes its own half.
struct Notes(UnsafeCell<[u32; 2]>);
// SAFETY: as above, and whoever ends it has it alone.
unsafe impl Sync for Notes {}
static ENDED: AtomicU32 = AtomicU32::new(0);
impl Pooled for Notes {
    fn last(&mut self, _: &mut At<'_, Drain>) {
        assert_eq!(*self.0.get_mut(), [1, 1]);
        ENDED.fetch_add(1, Relaxed);
    }
}
static POOL: LazyLock<Pool<Notes>> = LazyLock::new(Pool::new::<Fake>);

#[test]
fn the_last_ref_sees_what_the_others_did() {
    alone("the_last_ref_sees_what_the_others_did", || {
        let new = |at: &mut At<'_, Top>| {
            let new = Ref::new(at, &POOL, Notes(UnsafeCell::new([0; 2])));
            let new = new.expect("room for one");
            [new.clone(), new]
        };
        let write = |cpu: CpuId, notes: &Ref<Notes>| {
            // SAFETY: only this CPU's half, and nobody reads it before all have let go.
            unsafe { (&raw mut (*notes.0.get())[cpu.0 as usize]).write(1) }
        };
        both_let_go(new, write, |round| {
            while ENDED.load(Relaxed) <= round {
                thread::yield_now()
            }
        });
    })
}
fn a_frame_for_two(at: &mut At<'_, Top>) -> [Counted<Fake>; 2] {
    let new = Fake::memory().frames.take(at).expect("room for a few");
    [new.for_one_more().expect("room for two owners"), new]
}
/// Whoever is the last one that has a page writes there, and doesn't copy it. So it looks how many have it, and then it
/// has to see what the others did there.
#[test]
fn the_last_owner_sees_what_the_others_did() {
    alone("the_last_owner_sees_what_the_others_did", || {
        let shelf = Mutex::new(None);
        Fake::run(SETUP, |cpu, at, _| {
            for _ in 0..ROUNDS {
                let new = || a_frame_for_two(at);
                let mine = each_gets_one(cpu, &shelf, new);
                // Both write to the same word: the second CPU as long as it has the frame, and then the first.
                while cpu == CpuId(0) && mine.is_shared() {
                    thread::yield_now()
                }
                let word = FakeCpu::window(mine.frame()).cast::<u64>();
                // SAFETY: inside the frame. Nobody else writes there at the same time.
                unsafe { word.add(100).write(7) }
                drop(mine);
                own_errands(&mut at.lend())
            }
        });
    })
}
/// Whoever gets the frame next writes there at once, and the allocator does so before that.
#[test]
fn the_last_count_on_a_frame_sees_what_the_others_did() {
    alone("the_last_count_on_a_frame_sees_what_the_others_did", || {
        both_let_go(
            a_frame_for_two,
            |cpu, frame| {
                let words = FakeCpu::window(frame.frame()).cast::<u64>();
                // SAFETY: a word of this CPU's own, in a frame that it has a count on.
                unsafe { words.add(100 + cpu.0 as usize).write(7) }
            },
            |_| (),
        );
    })
}

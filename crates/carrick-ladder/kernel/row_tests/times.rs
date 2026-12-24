//! What takes how long. These rows only measure, so nothing starts them but a person. `tests/kernel_times.rs` says how.
use super::{Does, HERE, Machine, Row, record, round_done, rounds, shared};
use carrick_arch::{Arch, Frame, PAGE, Pages, Rights, UserVa};
use carrick_kernel::Cx;
use carrick_ladder::one_each::Cpu;
use carrick_mem::{Buffer, Mapped, NewMapping, Space, Transfer, UserRange};
use carrick_sync::{At, Current, Top};
use carrick_wire::Racy;
use core::{array::from_fn, hint::spin_loop, sync::atomic::Ordering::Relaxed};

/// Whether `test` is one of these. Then it is done.
pub fn row(row: &mut Row<'_, '_, '_>, test: &str) -> bool {
    match test {
        "copies_in_time" => row.copies_in_time(),
        _ => return false,
    }
    true
}
impl Row<'_, '_, '_> {
    /// Each CPU has a program that does nothing but copy.
    fn copies_in_time(&mut self) {
        let all: [_; 8] =
            from_fn(|n| ((n as u32) < record().cpus).then(|| self.launch(Does::TimesCopies)));
        for process in all.iter().flatten() {
            self.end_of(process);
        }
    }
}

const PAGES: usize = 16;
/// A byte, and 64 KiB. And how often in each round.
const COPIES: [(usize, u64); 2] = [(1, 20_000), (PAGES * PAGE, 400)];
/// Adds to `out` how long one copy into the program takes, in picoseconds, for each length: first into the space that is
/// active, where the CPU copies by itself, and then into another one, where the kernel holds each page meanwhile. Of all
/// rounds the shortest counts. All CPUs do the same at the same time.
pub fn times_copies(cx: &mut Cx<'_, Machine>) {
    let other = Space::new(&mut cx.at).expect("room");
    let buffer = Buffer::<Machine>::new(&mut cx.at, PAGES.ilog2() as u8).expect("room");
    let window = Cpu::window(Frame(buffer.start().0 / PAGE as u64));
    // SAFETY: the buffer is ours until the end, and nobody makes a reference to its bytes.
    let ours = unsafe { Racy::new(window, PAGES * PAGE) };
    assert_eq!(buffer.bytes(), PAGES * PAGE);
    let spaces = [&*cx.space, &*other];
    for space in spaces {
        map(&mut cx.at, &cx.me, space);
        // Every page is there before anything is measured.
        copies(&mut cx.at, &cx.me, space, &ours, PAGES * PAGE, 1);
    }
    let mut least = [[u64::MAX; 2]; 2];
    for _ in 0..rounds() {
        for (space, least) in spaces.iter().zip(&mut least) {
            for ((len, times), least) in COPIES.into_iter().zip(least) {
                HERE.come(record().cpus, || {
                    spin_loop();
                    true
                });
                let took = copies(&mut cx.at, &cx.me, space, &ours, len, times);
                *least = (*least).min(took * 1_000 / times)
            }
        }
        round_done()
    }
    for (out, least) in shared().out[4..].iter().zip(least.as_flattened()) {
        let picoseconds = *least as u128 * 1_000_000_000 / record().counter_hz as u128;
        out.fetch_add(picoseconds as u64 / u64::from(record().cpus), Relaxed);
    }
}
const PLACE: u64 = 1 << 21;
fn map(at: &mut At<'_, Top>, me: &Current<'_, Machine>, space: &Space<Machine>) {
    let new = NewMapping {
        at: UserVa::new(PLACE),
        pages: Pages(PAGES),
        rights: Rights {
            write: true,
            execute: false,
        },
        what: Mapped::Private(None),
    };
    space.map(at, me, new).expect("room");
}
/// How long they take, on the CPU's clock.
fn copies(
    at: &mut At<'_, Top>,
    me: &Current<'_, Machine>,
    space: &Space<Machine>,
    ours: &Racy<'_>,
    len: usize,
    times: u64,
) -> u64 {
    let to = UserRange::new(PLACE, len).expect("in the user half");
    let from = ours.part(0, len).expect("a part");
    let start = Cpu::now();
    for _ in 0..times {
        let done = Transfer::new(space, to).put(at, me, &from);
        done.expect("it may be written")
    }
    Cpu::now().0 - start.0
}

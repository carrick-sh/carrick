//! What a random program is made of.
use std::sync::atomic::Ordering::{self, *};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Op {
    Load(usize, Ordering),
    Store(usize, u32, Ordering),
    /// Adds 100.
    Add(usize, Ordering),
    /// If the first is there, it becomes the second. If not, it is a relaxed load.
    Swap(usize, u32, u32, Ordering),
    Fence(Ordering),
    /// Reads or writes a cell. This may be a race.
    Read,
    Write,
    Lock,
    Unlock,
    TryLock,
    ReadLock,
    WriteLock,
    TryReadLock,
    TryWriteLock,
    /// Either of them.
    RwUnlock,
    Yield,
    GiveWay,
    Park,
    Unpark(usize),
    /// How many there are of a counted pointer.
    Count,
    CloneAndDrop,
    Send(u32),
    Receive,
    TryReceive,
}
use Op::*;

/// Each has some operations of its own, among those on atomics.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Atomics,
    Fences,
    Cells,
    Locks,
    TryLocks,
    RwLocks,
    Yields,
    Tokens,
    Counts,
    Messages,
    Pauses,
}

/// The atomics that a program uses.
pub const ATOMICS: usize = 2;

/// SplitMix64 (Steele, Lea and Flood, 2014).
struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % end as u64) as usize
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
}

/// What each thread does. The last one starts the others.
pub fn program(kind: Kind, seed: u64) -> Vec<Vec<Op>> {
    let mut random = Random(seed << 8 | kind as u64);
    let threads = 2 + random.below(2);
    let most = if threads == 2 { 4 } else { 2 };
    let mut value = 0;

    (0..threads)
        .map(|me| {
            let mut ops = Vec::new();
            // What lets go of the lock that is held.
            let mut held = None;
            for _ in 0..1 + random.below(most) {
                value += 1;
                let op =
                    match own(&mut random, kind, threads, me, value) {
                        // One lock at a time. Taking another lets go of the first.
                        Some(
                            Lock | TryLock | ReadLock | WriteLock | TryReadLock | TryWriteLock,
                        ) if held.is_some() => held.take().unwrap(),
                        Some(op) => op,
                        None => atomic(&mut random, value),
                    };
                held = match op {
                    Lock => Some(Unlock),
                    ReadLock | WriteLock => Some(RwUnlock),
                    _ => held,
                };
                ops.push(op);
            }
            ops.extend(held);
            ops
        })
        .collect()
}

fn atomic(random: &mut Random, value: u32) -> Op {
    let at = random.below(ATOMICS);
    let change = random.pick(&[Relaxed, AcqRel, SeqCst]);
    match random.below(6) {
        0 | 1 => Load(at, random.pick(&[Relaxed, Relaxed, Acquire, SeqCst])),
        2 | 3 => Store(at, value, random.pick(&[Relaxed, Relaxed, Release, SeqCst])),
        4 => Add(at, change),
        _ => Swap(at, random.below(3) as u32, value, change),
    }
}

/// Sometimes an operation of this kind's own.
fn own(random: &mut Random, kind: Kind, threads: usize, me: usize, value: u32) -> Option<Op> {
    let next = (me + 1 + random.below(threads - 1)) % threads;
    let receives = me == threads - 1;
    let (one_in, ops): (usize, &[Op]) = match kind {
        Kind::Atomics => return None,
        Kind::Fences => (
            3,
            &[
                Fence(SeqCst),
                Fence(SeqCst),
                Fence(Acquire),
                Fence(Release),
                Fence(AcqRel),
            ],
        ),
        Kind::Cells => (4, &[Read, Write]),
        Kind::Locks => (2, &[Lock]),
        Kind::TryLocks => (2, &[Lock, TryLock]),
        Kind::RwLocks => (2, &[ReadLock, WriteLock, TryReadLock, TryWriteLock]),
        Kind::Yields => (3, &[Yield]),
        // Whoever waits for a token can't take the turn, until it comes.
        Kind::Pauses => (2, &[GiveWay, GiveWay, GiveWay, Park, Unpark(next)]),
        Kind::Tokens => (2, &[Park, Unpark(next), Unpark(next)]),
        Kind::Counts => (2, &[Count, CloneAndDrop]),
        Kind::Messages if receives => (1, &[Receive, TryReceive, TryReceive]),
        Kind::Messages => (2, &[Send(value)]),
    };
    (random.below(one_in) == 0).then(|| random.pick(ops))
}

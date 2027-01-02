//! Runs a program in the model.
use super::program::{Op, ATOMICS};
use loom::cell::UnsafeCell;
use loom::sync::atomic::{fence, AtomicU32, Ordering::*};
use loom::sync::{mpsc, Arc, Mutex, RwLock};
use loom::thread::{self, Thread};
use std::collections::BTreeSet;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Which orders to try, with at most that many forced switches.
#[derive(Clone, Copy, Debug)]
pub enum Search {
    /// Really every one
    EveryOrderWithin(Option<usize>),

    /// Those that can make a difference, as every model does
    OursWithin(Option<usize>),
}

/// What each thread has seen, and then the last value of each atomic.
pub type Outcome = Vec<Vec<u32>>;

struct Shared {
    atomics: [AtomicU32; ATOMICS],
    cell: UnsafeCell<u32>,
    lock: Mutex<()>,
    rw: RwLock<()>,
    threads: std::sync::Mutex<Vec<Option<Thread>>>,
    receiver: std::sync::Mutex<Option<mpsc::Receiver<u32>>>,
}

// SAFETY: loom runs one thread at a time, and says so if two may use the cell at once.
unsafe impl Send for Shared {}
// SAFETY: as above.
unsafe impl Sync for Shared {}

/// Every outcome, or why the model has stopped: a race or a deadlock.
pub fn outcomes(program: &[Vec<Op>], search: Search) -> Result<BTreeSet<Outcome>, String> {
    let all = std::sync::Arc::new(std::sync::Mutex::new(BTreeSet::new()));
    let seen = all.clone();
    let program = program.to_vec();

    let mut builder = loom::model::Builder::new();
    (builder.every_order, builder.preemption_bound) = match search {
        Search::EveryOrderWithin(limit) => (true, limit),
        Search::OursWithin(limit) => (false, limit),
    };
    let run = catch_unwind(AssertUnwindSafe(|| {
        builder.check(move || {
            let outcome = once(&program);
            seen.lock().unwrap().insert(outcome);
        })
    }));
    match run {
        Ok(()) => Ok(all.lock().unwrap().clone()),
        Err(why) => Err(match why.downcast::<String>() {
            Ok(why) => *why,
            Err(why) => why.downcast_ref::<&str>().unwrap_or(&"?").to_string(),
        }),
    }
}

fn once(program: &[Vec<Op>]) -> Outcome {
    let uses = |like: fn(&Op) -> bool| program.iter().flatten().any(like);
    let counted = uses(|op| matches!(op, Op::Count | Op::CloneAndDrop)).then(|| Arc::new(()));
    let (sender, receiver) = if uses(|op| matches!(op, Op::Send(_) | Op::Receive | Op::TryReceive))
    {
        let (sender, receiver) = mpsc::channel();
        (Some(sender), Some(receiver))
    } else {
        (None, None)
    };
    let shared = std::sync::Arc::new(Shared {
        atomics: Default::default(),
        cell: UnsafeCell::new(0),
        lock: Mutex::new(()),
        rw: RwLock::new(()),
        threads: std::sync::Mutex::new(vec![None; program.len()]),
        receiver: std::sync::Mutex::new(receiver),
    });

    let (ours, theirs) = program.split_last().unwrap();
    let know = |i: usize, thread: Thread| shared.threads.lock().unwrap()[i] = Some(thread);
    know(theirs.len(), thread::current());
    let others: Vec<_> = theirs
        .iter()
        .enumerate()
        .map(|(i, ops)| {
            let (shared, ops) = (shared.clone(), ops.clone());
            let (counted, sender) = (counted.clone(), sender.clone());
            let other = thread::spawn(move || body(&shared, &ops, counted, sender));
            know(i, other.thread().clone());
            other
        })
        .collect();

    let ours = body(&shared, ours, counted, sender);
    let mut outcome: Outcome = others.into_iter().map(|o| o.join().unwrap()).collect();
    outcome.push(ours);
    outcome.push(shared.atomics.iter().map(|a| a.load(SeqCst)).collect());
    outcome
}

fn body(
    shared: &Shared,
    ops: &[Op],
    counted: Option<Arc<()>>,
    sender: Option<mpsc::Sender<u32>>,
) -> Vec<u32> {
    let mut saw = Vec::new();
    let mut lock = None;
    let (mut reading, mut writing) = (None, None);

    for &op in ops {
        match op {
            Op::Load(at, order) => saw.push(shared.atomics[at].load(order)),
            Op::Store(at, value, order) => shared.atomics[at].store(value, order),
            Op::Add(at, order) => saw.push(shared.atomics[at].fetch_add(100, order)),
            Op::Swap(at, old, new, order) => {
                match shared.atomics[at].compare_exchange(old, new, order, Relaxed) {
                    Ok(old) => saw.push(10_000 + old),
                    Err(other) => saw.push(other),
                }
            }
            Op::Fence(order) => fence(order),
            // SAFETY: loom stops the model if another thread may write meanwhile.
            Op::Read => saw.push(shared.cell.with(|p| unsafe { *p })),
            // SAFETY: or use it at all.
            Op::Write => shared.cell.with_mut(|p| unsafe { *p += 1 }),
            Op::Lock => lock = Some(shared.lock.lock().unwrap()),
            Op::Unlock => lock = None,
            Op::TryLock => saw.push(shared.lock.try_lock().is_ok().into()),
            Op::ReadLock => reading = Some(shared.rw.read().unwrap()),
            Op::WriteLock => writing = Some(shared.rw.write().unwrap()),
            Op::TryReadLock => saw.push(shared.rw.try_read().is_ok().into()),
            Op::TryWriteLock => saw.push(shared.rw.try_write().is_ok().into()),
            Op::RwUnlock => (reading, writing) = (None, None),
            Op::Yield => thread::yield_now(),
            Op::GiveWay => thread::give_way(),
            Op::Park => thread::park(),
            Op::Unpark(who) => {
                let who = shared.threads.lock().unwrap()[who].clone();
                // It may not have been started yet.
                if let Some(who) = who {
                    who.unpark();
                }
            }
            Op::Count => saw.push(Arc::strong_count(counted.as_ref().unwrap()) as u32),
            Op::CloneAndDrop => drop(counted.clone()),
            Op::Send(value) => sender.as_ref().unwrap().send(value).unwrap(),
            Op::Receive | Op::TryReceive => {
                let receiver = shared.receiver.lock().unwrap().take().unwrap();
                saw.push(match op {
                    Op::Receive => receiver.recv().unwrap(),
                    _ => receiver.try_recv().unwrap_or(u32::MAX),
                });
                *shared.receiver.lock().unwrap() = Some(receiver);
            }
        }
    }
    drop((lock, reading, writing));
    saw
}

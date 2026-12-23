//! Every CPU exists before the first one runs, and none goes away until all have stopped.
use crate::{Backend, Cpu, CpuCount, CpuError, CpuId, EntryState, Stop};
use carrick_wire::wrong;
use std::{
    io,
    marker::PhantomData,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{Arc, Condvar, Mutex, MutexGuard},
};

/// ```text
/// starting --the last CPU is bound--> running --the last CPU has left--> over
///     \-----a CPU can't be made----> aborted
/// ```
pub struct Roster {
    cpus: CpuCount,
    now: Mutex<Count>,
    changed: Condvar,
}
#[derive(Default)]
struct Count {
    bound: u32,
    left: u32,
    /// The first CPU that couldn't be made. It never counts as bound, so `bound` stays short.
    failed: Option<(CpuId, CpuError)>,
    aborted: bool,
    panicked: bool,
}
impl Roster {
    /// Give each seat to one thread.
    ///
    /// Every seat must reach [`run_cpu`] or [`Roster::abort`]. If a seat is dropped without either,
    /// the other CPUs wait for ever in [`Roster::all_bound`].
    pub fn new(n: CpuCount) -> (Arc<Roster>, Vec<Seat>) {
        let roster = Roster {
            cpus: n,
            now: Mutex::default(),
            changed: Condvar::new(),
        };
        let seats = (0..n.get()).map(|id| Seat { id: CpuId(id) }).collect();
        (Arc::new(roster), seats)
    }
    fn now(&self) -> MutexGuard<'_, Count> {
        self.now.lock().expect("nothing panics while it holds this")
    }
    fn wait(&self, now: MutexGuard<'_, Count>, more: impl Fn(&Count) -> bool) -> bool {
        let now = self.changed.wait_while(now, |now| more(now));
        now.expect("as above").aborted
    }
    /// Each CPU's thread calls it once, when its CPU is bound. Waits for every CPU. Fails if any of
    /// them did.
    pub fn all_bound(&self) -> Result<Sealed, StartAborted> {
        let mut now = self.now();
        now.bound = now.bound.saturating_add(1);
        self.changed.notify_all();
        let all = self.cpus.get();
        match self.wait(now, |now| now.bound < all && !now.aborted) {
            false => Ok(Sealed(())),
            true => Err(StartAborted),
        }
    }
    /// This CPU couldn't be made, so none will run.
    pub fn abort(&self, id: CpuId, why: CpuError) {
        let mut now = self.now();
        if !now.aborted {
            now.failed = Some((id, why));
            now.aborted = true;
        }
        if !wrong!(AbortTellsNobody) {
            self.changed.notify_all();
        }
    }
    /// The first CPU that couldn't be made, or panicked while running, and why. It answers once.
    pub fn failure(&self) -> Option<(CpuId, CpuError)> {
        self.now().failed.take()
    }
    /// Each CPU's thread calls it once, when its CPU has stopped for good. Waits for every CPU.
    pub fn all_left(&self, _: Sealed) {
        self.leave();
        self.wait(self.now(), |now| now.left < self.cpus.get());
    }
    fn end_on_panic(&self, id: CpuId) {
        let mut now = self.now();
        if !now.panicked {
            now.panicked = true;
            if now.failed.is_none() {
                now.failed = Some((id, CpuError(io::Error::other("its thread panicked"))));
            }
        }
    }
    /// True once any CPU thread has panicked while running. Safe to ask from any thread, any
    /// number of times.
    pub fn is_panicked(&self) -> bool {
        self.now().panicked
    }
    fn leave(&self) {
        let mut now = self.now();
        now.left = now.left.saturating_add(1);
        drop(now);
        self.changed.notify_all();
    }
}

/// The right to make one CPU. `bind` uses it up, so no CPU is made twice.
#[derive(Debug)]
pub struct Seat {
    id: CpuId,
}
impl Seat {
    pub fn id(&self) -> CpuId {
        self.id
    }
    /// This thread runs the CPU from now on.
    pub fn sit(self) -> Seated {
        Seated {
            id: self.id,
            here: PhantomData,
        }
    }
}
/// Which CPU this thread runs. It can't be sent or shared.
#[derive(Debug)]
pub struct Seated {
    id: CpuId,
    here: PhantomData<*mut ()>,
}
impl Seated {
    pub fn id(&self) -> CpuId {
        self.id
    }
}

/// Proof that every CPU is bound, and that no more will come.
#[derive(Debug)]
pub struct Sealed(());

/// Another CPU couldn't be made. [`Roster::failure`] has the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartAborted;

/// What a CPU's thread does after a stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    Again,
    Leave,
}

/// A CPU thread's whole life. `on_stop` decides everything, and may ask the CPU for its registers. A
/// panic while binding aborts the start; a panic while running records the CPU in
/// [`Roster::failure`], sets the panicked flag, kicks every other CPU, waits until all CPUs have left
/// before destroying any CPU (so no backend destroys a vCPU while peers run), and then resumes the
/// panic on this thread.
///
/// Once another CPU has panicked, `Stop::Kicked` leaves without calling `on_stop`; every other
/// stop is passed to `on_stop` once before leaving. Do not hold a CPU inside `on_stop` without
/// checking [`Roster::is_panicked`], or the panicking thread waits for it.
pub fn run_cpu<B: Backend>(
    vm: Arc<B>,
    roster: Arc<Roster>,
    seat: Seat,
    entry: &EntryState,
    on_stop: &dyn Fn(&mut B::Cpu, Stop) -> Next,
) {
    let id = seat.id();
    let mut place = Place {
        roster: &roster,
        id,
        running: false,
    };
    let mut cpu = match vm.bind(seat, entry) {
        Ok(cpu) => cpu,
        Err(why) => return roster.abort(id, why),
    };
    let Ok(sealed) = roster.all_bound() else {
        return;
    };
    place.running = true;
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        loop {
            let stop = cpu.run(&sealed);
            let panicked = roster.is_panicked();
            if panicked && matches!(stop, Stop::Kicked) {
                break;
            }
            if on_stop(&mut cpu, stop) != Next::Again || panicked {
                break;
            }
        }
    }));
    if outcome.is_err() {
        roster.end_on_panic(id);
        for other in (0..roster.cpus.get()).filter(|&other| other != id.0) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the first panic is the one to report, and the other CPUs need their kick"
            )]
            let _ = catch_unwind(AssertUnwindSafe(|| vm.kick(CpuId(other))));
        }
    }
    drop(place);
    roster.all_left(sealed);
    drop(cpu);
    if let Err(payload) = outcome {
        resume_unwind(payload);
    }
}
/// Tells the others if this thread panics.
struct Place<'a> {
    roster: &'a Roster,
    id: CpuId,
    running: bool,
}
impl Drop for Place<'_> {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            return;
        }
        if self.running {
            self.roster.leave();
        } else {
            let why = io::Error::other("its thread panicked");
            self.roster.abort(self.id, CpuError(why));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc::channel, thread, time::Duration};

    /// Here and not beside the others, because only here one can see that a thread waits.
    #[test]
    fn one_failed_bind_stops_all() {
        const CPUS: u32 = 4;
        /// Far longer than it takes.
        const LIMIT: Duration = Duration::from_secs(10);
        let (roster, seats) = Roster::new(CpuCount::new(CPUS).unwrap());
        let why = |text: &str| CpuError(io::Error::other(text.to_owned()));
        let (bad, good) = seats.split_first().unwrap();
        let (tell, news) = channel();
        for _ in good {
            let (tell, roster) = (tell.clone(), roster.clone());
            thread::spawn(move || tell.send(roster.all_bound().map(drop)));
        }
        // Whoever has counted itself keeps the lock until it waits.
        while roster.now().bound < CPUS - 1 {
            thread::yield_now()
        }
        roster.abort(bad.id(), why("no room"));
        for _ in good {
            let heard = news.recv_timeout(LIMIT).expect("nobody told it");
            assert_eq!(heard, Err(StartAborted));
        }
        // One that comes late learns it too, and the first reason stays.
        assert_eq!(roster.all_bound().map(drop), Err(StartAborted));
        roster.abort(CpuId(2), why("no room either"));
        let (id, CpuError(first)) = roster.failure().expect("a reason");
        assert_eq!((id, first.to_string().as_str()), (CpuId(0), "no room"));
    }
}

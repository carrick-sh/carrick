//! SCRATCH (#4384): count and time the shared lane's dispatcher lock.
use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::Instant;

use carrick_kernel::dispatch::SyscallDispatcher;

const N: usize = 64; // 0..=43 host-file ops, 50.. sites
#[derive(Default)]
struct Cell { n: AtomicU64, contended: AtomicU64, wait: AtomicU64, hold: AtomicU64, max_wait: AtomicU64, max_hold: AtomicU64 }
static CELLS: [Cell; N] = [const { Cell { n: AtomicU64::new(0), contended: AtomicU64::new(0), wait: AtomicU64::new(0), hold: AtomicU64::new(0), max_wait: AtomicU64::new(0), max_hold: AtomicU64::new(0) } }; N];
static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

pub(crate) const FORWARD: usize = 50;
pub(crate) const RESUME: usize = 51;
pub(crate) const EXEC_LOAD: usize = 52;
pub(crate) const ROOT_EXEC: usize = 53;
pub(crate) const FORK_SEED: usize = 54;

pub(crate) struct Timed<'a> { guard: MutexGuard<'a, SyscallDispatcher>, site: usize, since: Instant, wait: u64, contended: bool }
impl Deref for Timed<'_> { type Target = SyscallDispatcher; fn deref(&self) -> &SyscallDispatcher { &self.guard } }
impl DerefMut for Timed<'_> { fn deref_mut(&mut self) -> &mut SyscallDispatcher { &mut self.guard } }
impl Drop for Timed<'_> {
    fn drop(&mut self) {
        let hold = self.since.elapsed().as_nanos() as u64;
        let c = &CELLS[self.site];
        c.n.fetch_add(1, Relaxed);
        c.contended.fetch_add(u64::from(self.contended), Relaxed);
        c.wait.fetch_add(self.wait, Relaxed);
        c.hold.fetch_add(hold, Relaxed);
        c.max_wait.fetch_max(self.wait, Relaxed);
        c.max_hold.fetch_max(hold, Relaxed);
    }
}
pub(crate) fn lock(m: &Mutex<SyscallDispatcher>, site: usize) -> Result<Timed<'_>, PoisonError<()>> {
    START.get_or_init(Instant::now);
    match m.try_lock() {
        Ok(guard) => Ok(Timed { guard, site, since: Instant::now(), wait: 0, contended: false }),
        Err(TryLockError::Poisoned(_)) => Err(PoisonError::new(())),
        Err(TryLockError::WouldBlock) => {
            let t = Instant::now();
            let guard = m.lock().map_err(|_| PoisonError::new(()))?;
            let since = Instant::now();
            Ok(Timed { guard, site, since, wait: (since - t).as_nanos() as u64, contended: true })
        }
    }
}
/// The host-file op of a record: its cell.
pub(crate) fn op_site(record: &[u8]) -> usize {
    carrick_core_abi::host_file::request_parts(record).map_or(63, |(h, _, _)| h.op as usize)
}
pub(crate) fn dump(ring: &carrick_el1_abi::Counters) {
    let Some(path) = std::env::var_os("CARRICK_LOCKSTAT_OUT") else { return };
    let wall = START.get().map_or(0, |s| s.elapsed().as_nanos() as u64);
    let mut out = format!("wall_ns={wall}\n");
    let mut t = [0u64; 4];
    let mut rows = BTreeMap::new();
    for (i, c) in CELLS.iter().enumerate() {
        let v = [&c.n, &c.contended, &c.wait, &c.hold, &c.max_wait, &c.max_hold].map(|a| a.load(Relaxed));
        if v[0] == 0 { continue; }
        for k in 0..4 { t[k] += v[k]; }
        rows.insert(i, v);
    }
    out += &format!("total n={} contended={} wait_ns={} hold_ns={}\n", t[0], t[1], t[2], t[3]);
    for (i, v) in rows {
        out += &format!("site={i} n={} contended={} wait_ns={} hold_ns={} max_wait_ns={} max_hold_ns={}\n", v[0], v[1], v[2], v[3], v[4], v[5]);
    }
    let sum = |a: &[AtomicU64]| a.iter().map(|c| c.load(Relaxed)).sum::<u64>();
    out += &format!("ring served={} forwarded={} refused={} venue_refused={}\n", sum(&ring.served), sum(&ring.forwarded), sum(&ring.refused), sum(&ring.venue_refused));
    for nr in 0..512 {
        let (s, f, r) = (ring.served[nr].load(Relaxed), ring.forwarded[nr].load(Relaxed), ring.refused[nr].load(Relaxed));
        if s + f + r != 0 { out += &format!("nr={nr} served={s} forwarded={f} refused={r}\n"); }
    }
    let _ = std::fs::write(path, out);
}

//! For measuring only (#5429): what each CPU's thread and its askers did last.
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

#[derive(Default)]
pub struct Watch {
    /// Questions whose exit was sent, whether that call has returned, and with what.
    pub sending: AtomicU64,
    pub sent: AtomicU64,
    pub said: AtomicU64,
    /// Questions that found an answer.
    pub answered: AtomicU64,
    /// Into `hv_vcpu_run`, and out of it.
    pub into: AtomicU64,
    pub out: AtomicU64,
    pub cancelled: AtomicU64,
    /// Cancelled, and nobody had asked.
    pub for_nobody: AtomicU64,
    pub rings: AtomicU64,
    pub other: AtomicU64,
    /// When it came out last: place, PSTATE, and its alarm's control and time.
    pub at: [AtomicU64; 4],
}
pub static ALL: [Watch; 8] = [const { new() }; 8];
const fn new() -> Watch {
    const N: AtomicU64 = AtomicU64::new(0);
    Watch {
        sending: N,
        sent: N,
        said: N,
        answered: N,
        into: N,
        out: N,
        cancelled: N,
        for_nobody: N,
        rings: N,
        other: N,
        at: [N; 4],
    }
}
pub fn one(cpu: u32) -> &'static Watch {
    &ALL[cpu as usize % 8]
}
pub fn add(what: &AtomicU64) {
    what.fetch_add(1, SeqCst);
}
pub fn says(cpus: u32) -> String {
    let read = |n: &AtomicU64| n.load(SeqCst);
    let line = |cpu| {
        let w = one(cpu);
        let inside = read(&w.into) != read(&w.out);
        let [pc, pstate, alarm, due] = [0, 1, 2, 3].map(|n| read(&w.at[n]));
        format!(
            "cpu {cpu}: asked {} sent {} (last said {}) answered {} | in {} out {} {} | cancelled {} of them for nobody {} rings {} other {} | pc {pc:#x} pstate {pstate:#x} (I {}) alarm {alarm:#x} due {due:#x}\n",
            read(&w.sending),
            read(&w.sent),
            read(&w.said),
            read(&w.answered),
            read(&w.into),
            read(&w.out),
            if inside { "INSIDE" } else { "outside" },
            read(&w.cancelled),
            read(&w.for_nobody),
            read(&w.rings),
            read(&w.other),
            pstate >> 7 & 1,
        )
    };
    (0..cpus).map(line).collect()
}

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
    /// When the last exit was sent: just before the call, and just after it.
    pub sent_at: [AtomicU64; 2],
    /// The last returns of `hv_vcpu_run`, each with its time and its reason, and the last time it went in.
    pub returns: [[AtomicU64; 2]; 8],
    pub in_at: AtomicU64,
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
        sent_at: [N; 2],
        returns: [const { [N; 2] }; 8],
        in_at: N,
    }
}
pub fn one(cpu: u32) -> &'static Watch {
    &ALL[cpu as usize % 8]
}
pub fn add(what: &AtomicU64) {
    what.fetch_add(1, SeqCst);
}
/// The host's own counter, 24 MHz.
pub fn ticks() -> u64 {
    let now;
    // SAFETY: every program may read it.
    unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) now, options(nostack)) };
    now
}
impl Watch {
    pub fn goes_in(&self) {
        self.in_at.store(ticks(), SeqCst);
        add(&self.into)
    }
    /// `reason`: 0 for CANCELED, 1 for EXCEPTION, 2 for the alarm.
    pub fn comes_out(&self, reason: u32) {
        let at = ticks();
        let n = self.out.fetch_add(1, SeqCst);
        let [time, why] = &self.returns[n as usize % 8];
        time.store(at, SeqCst);
        why.store(reason.into(), SeqCst)
    }
    /// The last returns and the last way in, in us from the moment when the last exit had been sent. The call itself began at the first
    /// number.
    pub fn around_the_exit(&self) -> String {
        let [begun, ended] = [0, 1].map(|n| self.sent_at[n].load(SeqCst));
        let us = |at: u64| (at as f64 - ended as f64) / 24.0;
        let out = self.out.load(SeqCst);
        let returns: Vec<_> = (out.saturating_sub(5)..out)
            .map(|n| {
                let [time, why] = &self.returns[n as usize % 8];
                format!("{:+.2}: reason {}", us(time.load(SeqCst)), why.load(SeqCst))
            })
            .collect();
        format!(
            "exit sent from {:+.2} to 0, runs ended at {returns:?}, last went in at {:+.2}",
            us(begun),
            us(self.in_at.load(SeqCst))
        )
    }
}
pub fn says(cpus: u32) -> String {
    let read = |n: &AtomicU64| n.load(SeqCst);
    let line = |cpu| {
        let w = one(cpu);
        let inside = read(&w.into) != read(&w.out);
        let [pc, pstate, alarm, due] = [0, 1, 2, 3].map(|n| read(&w.at[n]));
        format!(
            "cpu {cpu}: asked {} sent {} (last said {}) answered {} | in {} out {} {} | cancelled {} of them for nobody {} rings {} other {} | pc {pc:#x} pstate {pstate:#x} (I {}) alarm {alarm:#x} due {due:#x} | {}\n",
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
            w.around_the_exit(),
        )
    };
    (0..cpus).map(line).collect()
}

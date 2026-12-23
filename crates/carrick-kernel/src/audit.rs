//! Looks at every waiter while all CPUs are idle, and names what should have run.
#![deny(clippy::todo)]
use crate::{AllIdle, Channel, job::Job};
use carrick_arch::{Arch, CpuId, StackUse};
use carrick_mem::Sys;
use carrick_sync::Waits;
use core::fmt::{self, Display, Write};

/// A law that doesn't hold, in words for the report.
#[derive(Clone, Copy, Debug)]
pub struct Finding(pub &'static str);

/// Text for whoever has to explain why nothing moves. What doesn't fit is left out.
pub struct StallReport {
    text: [u8; StallReport::LEN],
    len: usize,
}
impl StallReport {
    /// A crash record has room for this and the [`Finding`].
    const LEN: usize = 384;
    pub(crate) fn new() -> StallReport {
        StallReport {
            text: [0; Self::LEN],
            len: 0,
        }
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub(crate) fn clear(&mut self) {
        self.len = 0
    }
    /// It's about something else now.
    pub(crate) fn about(&mut self, what: fmt::Arguments<'_>) {
        self.clear();
        self.say(what)
    }
    pub(crate) fn say(&mut self, what: fmt::Arguments<'_>) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "what doesn't fit is left out"
        )]
        let _ = self.write_fmt(what);
    }
}
impl Write for StallReport {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            let mut whole = [0; 4];
            let whole = c.encode_utf8(&mut whole).as_bytes();
            let room = self.text.get_mut(self.len..self.len + whole.len());
            room.ok_or(fmt::Error)?.copy_from_slice(whole);
            self.len += whole.len()
        }
        Ok(())
    }
}
impl Display for StallReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = self
            .text
            .get(..self.len)
            .and_then(|t| str::from_utf8(t).ok());
        f.write_str(text.unwrap_or("?"))
    }
}

pub static SPENT: [core::sync::atomic::AtomicU64; 4] = [const { core::sync::atomic::AtomicU64::new(0) }; 4];
/// Should anybody have gone on, does the memory add up, and is any stack nearly full? The first thing that it
/// finds is in the report.
pub(crate) fn audit<S: Sys>(
    idle: &mut AllIdle<'_, S>,
    mut cpus: impl Iterator<Item = CpuId>,
) -> Result<(), Finding> {
    let kernel = idle.kernel;
    let t0 = S::A::now().0;
    idle.each(&kernel.threads, |thread, idle| {
        let AllIdle { at, report, .. } = idle;
        report.about(format_args!("thread {} waits for ", thread.id().0));
        // SAFETY: that's what an `AllIdle` says, and the run queue's lock has carried over what each CPU did.
        match unsafe { thread.word().check(at, report) } {
            Waits::No | Waits::Rightly => Ok(()),
            Waits::Overlooked => Err(Finding("a thread sleeps that should have gone on")),
        }
    })?;
    idle.each(&kernel.processes, |process, idle| {
        idle.report.clear();
        process.role().audit(idle).inspect_err(|_| {
            let gap = if idle.report.is_empty() { "" } else { " " };
            idle.report.say(format_args!("{gap}(in "));
            process.role().describe(&mut idle.report);
            idle.report.say(format_args!(")"))
        })
    })?;
    idle.each(&kernel.jobs, Job::audit)?;
    idle.each(&kernel.channels, Channel::audit)?;
    kernel.kinds.each().try_for_each(|kind| kind.audit(idle))?;
    let (all, shown) = (idle.waiting, idle.shown);
    if all != shown {
        let what = format_args!("{all} wait, and {shown} were shown");
        idle.report.about(what);
        return Err(Finding(if shown < all {
            "objects wait that nobody shows"
        } else {
            "somebody shows an object twice"
        }));
    }
    let t1 = S::A::now().0;
    cpus.try_for_each(|cpu| {
        let used = S::A::own_stack_use(cpu);
        if used.leaves_a_quarter() {
            return Ok(());
        }
        let StackUse { deepest, len } = used;
        let what = format_args!("CPU {} has used {deepest} of {len} bytes", cpu.0);
        idle.report.about(what);
        Err(Finding("STACK: a CPU's own stack is nearly full"))
    })?;
    idle.report.clear();
    // SAFETY: that's what an `AllIdle` says. No CPU goes to sleep with anything on its drain list, and none makes
    // a stack now.
    let t2 = S::A::now().0;
    let r = unsafe { S::memory().check(&mut idle.at()) }.map_err(Finding);
    let t3 = S::A::now().0;
    for (n, t) in [t1 - t0, t2 - t1, t3 - t2, 1].into_iter().enumerate() {
        SPENT[n].fetch_add(t, core::sync::atomic::Ordering::Relaxed);
    }
    r
}

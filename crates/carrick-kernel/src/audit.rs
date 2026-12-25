//! Looks at every waiter while all CPUs are idle, and names what should have run.
#![deny(clippy::todo)]
use crate::{AllIdle, Channel, Container, boot::Checks, job::Job};
use carrick_arch::{Arch, CpuId, StackUse};
use carrick_mem::{Stacks, Sys};
use carrick_sync::Waits;
use carrick_wire::wrong;
use core::fmt::{self, Display, Write};

/// A law that doesn't hold, in words for the report.
#[derive(Clone, Copy, Debug)]
pub struct Finding(pub &'static str);

/// Text for whoever has to explain why nothing moves. What doesn't fit is left out.
pub struct StallReport {
    /// Bare: room for the report's text.
    text: [u8; StallReport::LEN],
    /// Bare: how many bytes of it are text.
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

/// Should anybody have gone on, does the memory add up, and is any stack nearly full? The first thing that it
/// finds is in the report. What it can't see is in `core.md` 3.8.
pub(crate) fn audit<S: Sys>(
    idle: &mut AllIdle<'_, S>,
    checks: &Checks<S>,
    mut cpus: impl Iterator<Item = CpuId>,
) -> Result<(), Finding> {
    let kernel = idle.kernel;
    // Nobody sleeps between taking a stack and giving it to a thread, or on the way back.
    let mut have_one = 0;
    idle.each(kernel.threads, |thread, idle| {
        let AllIdle { at, report, .. } = idle;
        let has_stack = (checks.has_stack)(thread.seat());
        have_one += usize::from(has_stack);
        // Its first thread has a process's number in the container, and slice 2 has no others.
        let is_committed = (thread.program.as_ref())
            .is_some_and(|program| program.process.container().has(at, thread.id()));
        report.about(format_args!("thread {} waits for ", thread.id().0));
        // SAFETY: that's what an `AllIdle` says, and the run queue's lock has carried over what each CPU did.
        match unsafe { thread.word().check(at, report) } {
            // It is new, or has been woken, and no CPU has it. One that has left its stack for good is only a record.
            // Or it's a child that its parent hasn't committed yet, and then nobody may queue it.
            Waits::No
                if has_stack
                    && ((checks.is_started)(thread.seat())
                        || is_committed
                        || wrong!(UncommittedIsLost)) =>
            {
                report.about(format_args!("thread {}", thread.id().0));
                Err(Finding("a thread could run, and nobody has queued it"))
            }
            Waits::No | Waits::Rightly => Ok(()),
            Waits::Overlooked => Err(Finding("a thread sleeps that should have gone on")),
        }
    })?;
    let out = S::memory().stacks.out(&mut idle.at());
    if out != have_one {
        let what = format_args!("{out} are out, and {have_one} threads have one");
        idle.report.about(what);
        return Err(Finding(
            "STACK: the threads don't have the stacks that are out",
        ));
    }
    idle.each(kernel.containers, Container::audit)?;
    idle.each(kernel.processes, |process, idle| {
        if let Some(thread) = process.is_lost(&mut idle.at()) {
            idle.report
                .about(format_args!("the process of thread {}", thread.0));
            return Err(Finding("a process is in no container"));
        }
        if let Some(thread) = process.not_told(&mut idle.at()) {
            idle.report.about(format_args!("thread {}", thread.0));
            return Err(Finding("a process ends, and its thread hasn't heard of it"));
        }
        idle.report.clear();
        process.role().audit(idle).inspect_err(|_| {
            let gap = if idle.report.is_empty() { "" } else { " " };
            idle.report.say(format_args!("{gap}(in "));
            process.role().describe(&mut idle.report);
            idle.report.say(format_args!(")"))
        })
    })?;
    idle.each(kernel.jobs, Job::audit)?;
    idle.each(kernel.channels, Channel::audit)?;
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
    unsafe { S::memory().check(&mut idle.at()) }.map_err(|what| {
        if what == Stacks::<S>::TOO_DEEP {
            let deepest = S::memory().stacks.deepest(&mut idle.at());
            idle.report.about(format_args!("{deepest} bytes"))
        }
        Finding(what)
    })
}

//! Looks at every waiter while all CPUs are idle, and names what should have run.
#![deny(clippy::todo)]
use crate::AllIdle;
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
    /// It's about something else now.
    pub(crate) fn about(&mut self, what: fmt::Arguments<'_>) {
        self.len = 0;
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

/// Should anybody have gone on? The first one that it finds is in the report.
pub(crate) fn audit<S: Sys>(idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
    let kernel = idle.kernel;
    let mut last = None;
    while let Some(thread) = kernel.threads.after(&mut idle.at(), last.as_ref()) {
        let AllIdle { at, report, .. } = idle;
        report.about(format_args!("thread {} waits for ", thread.id().0));
        // SAFETY: that's what an `AllIdle` says, and the run queue's lock has carried over what each CPU did.
        let waits = unsafe { thread.word().check(at, report) };
        if waits == Waits::Overlooked {
            return Err(Finding("a thread sleeps that should have gone on"));
        }
        last = Some(thread)
    }
    let mut last = None;
    while let Some(process) = kernel.processes.after(&mut idle.at(), last.as_ref()) {
        if let Err(finding) = process.role().audit(idle) {
            idle.report.say(format_args!(", in "));
            process.role().describe(&mut idle.report);
            return Err(finding);
        }
        last = Some(process)
    }
    let mut last = None;
    while let Some(job) = kernel.jobs.after(&mut idle.at(), last.as_ref()) {
        job.audit(idle)?;
        last = Some(job)
    }
    let mut last = None;
    while let Some(channel) = kernel.channels.after(&mut idle.at(), last.as_ref()) {
        channel.audit(idle)?;
        last = Some(channel)
    }
    kernel.kinds.each().try_for_each(|kind| kind.audit(idle))?;
    let (all, seen) = (idle.waiting, idle.seen);
    if all != seen {
        let what = format_args!("{all} wait, and {seen} were found");
        idle.report.about(what);
        return Err(Finding("objects wait that nobody looks after"));
    }
    Ok(())
}

//! What the embedder has started, and hears of. A job is an object and not a thread: each step is a grant.
//!
//! | It is | It waits for | Then it sends |
//! |---|---|---|
//! | loading | `Loaded` at the process's gate | `Loaded`, or why there's no program |
//! | running | `Closed` at the same gate | |
//! | emptying | `Taken` on each of its streams: every byte that was written | |
//! | reporting | the one slot for reports | `Ended` |
#![deny(clippy::todo)]
use crate::{
    AllIdle, Channel, Finding, InFlight, Kernel, Launch, OutGot, OutWant, Outgoing, OwnedSlot,
    Process, Requests, Stream, ThisCpu,
    host::Reports,
    process::{Got, Members, Want},
};
use carrick_mem::{Pooled, Ref, Sys};
use carrick_sync::{At, Drain, Law, Level, Locked, MembersL, Node, ObjectL, Observer, Top};
use carrick_wire::{JobId, News, Request, StartError, check, must, stop, wrong};
use core::hint::spin_loop;

pub(crate) struct Job<S: Sys> {
    id: JobId,
    requests: &'static Requests<S>,
    /// Not the streams themselves, or it would keep them open.
    streams: [Option<Ref<Channel<S>>>; 3],
    now: Locked<Now<S>, ObjectL, S>,
    program: Node<Members<S>, MembersL, S>,
    bytes: Node<Outgoing<S>, ObjectL, S>,
    report: Node<Reports, ObjectL, S>,
}
struct Now<S: Sys> {
    /// Until the program is over.
    process: Option<Ref<Process<S>>>,
    /// How it was, from then on, until the host has been told.
    news: Option<News>,
    /// How many of its streams are empty.
    empty: usize,
}
impl<S: Sys> Law for Now<S> {
    /// Nobody waits for a job. It waits for others.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for Job<S> {
    /// Only what a job waits for keeps it alive. So one that forgets its next step ends here.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        // A launch that failed has neither.
        let done = self
            .now
            .with(at, |now, _| now.process.is_none() && now.news.is_none());
        check(
            done,
            "a job went before the host knew how its program ended",
        );
    }
}
impl<S: Sys> Job<S> {
    /// If it fails, the host has heard nothing yet.
    pub(crate) fn launch(
        at: &mut At<'_, Top>,
        kernel: &'static Kernel<S>,
        id: JobId,
        what: Launch<S>,
    ) -> Result<(), StartError> {
        let channel = |end: &Option<Ref<Stream<S>>>| end.as_ref().map(|end| end.channel().clone());
        let job = Job {
            id,
            requests: kernel.requests,
            streams: what.stdio.each_ref().map(channel),
            now: Locked::new(Now {
                process: None,
                news: None,
                empty: 0,
            }),
            program: Node::new(),
            bytes: Node::new(),
            report: Node::new(),
        };
        // First, or there might be a program that nobody follows.
        let job = Ref::new(at, &kernel.jobs, job)?;
        let process = kernel.launch(at, what)?;
        job.now
            .with(at, |now, _| now.process = Some(process.clone()));
        let members = &process.members;
        members.enrol(at, &job, |job: &Self| &job.program, Want::Loaded);
        Ok(())
    }
    /// For the idle check: each gate where it may wait.
    pub(crate) fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        let (process, empty) = self
            .now
            .with(&mut idle.at(), |now, _| (now.process.clone(), now.empty));
        if let Some(process) = process {
            idle.look(&process.members, &self.program)?
        }
        let last = empty.checked_sub(1).and_then(|n| self.streams.get(n));
        if let Some(Some(stream)) = last {
            idle.look(&stream.out, &self.bytes)?
        }
        idle.look(&self.requests.reports, &self.report)
    }
    /// The program has ended, or there will never be one.
    fn over(this: &Ref<Self>, at: &mut At<'_, Drain>, news: News) {
        // The process goes, and it may have been the last to have the streams open.
        let process = this.now.with(at, |now, _| {
            now.news = Some(news);
            now.process.take()
        });
        drop(process);
        if wrong!(ReportBeforeTheBytes) {
            return Job::report(this, at, news);
        }
        Job::empty_the_next(this, at)
    }
    fn empty_the_next(this: &Ref<Self>, at: &mut At<'_, Drain>) {
        let (next, news) = this.now.with(at, |now, _| {
            let streams = this.streams.iter().enumerate();
            let streams = streams.take(if wrong!(StderrIsForgotten) { 2 } else { 3 });
            let mut rest = streams.skip(now.empty);
            let step = if wrong!(EmptyOneOnly) { 3 } else { 1 };
            let next = rest.find_map(|(n, stream)| Some((n + step, stream.as_ref()?)));
            if let Some((empty, _)) = next {
                now.empty = empty
            }
            (next, now.news)
        });
        match next {
            Some((_, stream)) => {
                let all = stream.out.with(at, |out, _| out.written());
                let all = all.saturating_sub(wrong!(OneByteLess).into());
                let bytes = &stream.out;
                bytes.enrol(at, this, |job: &Self| &job.bytes, OutWant::Taken(all))
            }
            None => Job::report(this, at, must(news, "a job is over, and nobody said how")),
        }
    }
    fn report(this: &Ref<Self>, at: &mut At<'_, Drain>, news: News) {
        let reports = &this.requests.reports;
        reports.enrol(at, this, |job: &Self| &job.report, news)
    }
}
/// Sends news of a job. The slot came from [`Requests::reports`].
pub(crate) fn report<S: Sys, H: Level>(
    at: &mut At<'_, H>,
    job: JobId,
    (slot, news): (OwnedSlot, News),
) {
    let (cpu, _) = ThisCpu::<S>::here(at);
    cpu.host
        .start(slot, Request::Report { job, news }, InFlight::Report)
}

impl<S: Sys> Observer<Members<S>> for Job<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: Got) {
        match got {
            Got::Loaded(Ok(())) => Job::report(this, at, News::Loaded),
            Got::Loaded(Err(why)) => Job::over(this, at, News::NotStarted(why)),
            Got::Closed(end) => Job::over(this, at, News::Ended(end)),
            Got::Sole(_) => stop("a job never has the process to itself"),
        }
    }
}
impl<S: Sys> Observer<Outgoing<S>> for Job<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: OutGot) {
        match got {
            OutGot::Taken => Job::empty_the_next(this, at),
            OutGot::Room(_) | OutGot::Broken(_) | OutGot::ToSend(..) | OutGot::Over(_) => {
                stop("a job only waits until its bytes are gone")
            }
        }
    }
}
impl<S: Sys> Observer<Reports> for Job<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: (OwnedSlot, News)) {
        let (_, news) = got;
        report::<S, _>(at, this.id, got);
        match news {
            News::Loaded => {
                let process = this.now.with(at, |now, _| now.process.clone());
                let process = must(process, "a job that runs has a process");
                let members = &process.members;
                if !wrong!(JobForgetsItsNextStep) {
                    members.enrol(at, this, |job: &Self| &job.program, Want::Closed)
                }
            }
            News::NotStarted(_) | News::Ended(_) => {
                this.now.with(at, |now, _| now.news = None);
                if wrong!(ReportBeforeTheBytes) {
                    // Time enough for the embedder to look, before the bytes go.
                    ThisCpu::<S>::here(at).0.host.ring();
                    (0..100_000).for_each(|_| spin_loop())
                }
            }
        }
    }
}

//! What the embedder has started, and hears of. A job is an object and not a thread: each step is a grant.
//!
//! | It is | It waits for | Then it sends |
//! |---|---|---|
//! | loading | `Loaded` at the process's gate | `Loaded` |
//! | running | the last process of its container to leave | |
//! | emptying | `Taken` on each of its streams: every byte that was written | |
//! | reporting | the one slot for reports | `Ended`, or why there's no program |
//!
//! If there is no program, it's emptying at once. Nothing was written then, but the host has to know each stream
//! before it hears that the job is over.
#![deny(clippy::todo)]
use crate::{
    AllIdle, Census, Channel, Finding, InFlight, Kernel, Kill, OutGot, OutWant, Outgoing,
    OwnedSlot, Process, Requests, Stream, ThisCpu,
    host::Reports,
    process::{Got, Members, Want},
};
use carrick_mem::{NoMemory, Pooled, Ref, Sys};
use carrick_sync::{
    At, ContainerL, Drain, Law, Level, Locked, MembersL, Node, ObjectL, Observer, Top,
};
use carrick_wire::{End, JobId, News, Request, StartError, check, must, stop, wrong};
use core::hint::spin_loop;

pub(crate) struct Job<S: Sys> {
    id: JobId,
    requests: &'static Requests<S>,
    now: Locked<Now<S>, ObjectL, S>,
    program: Node<Members<S>, MembersL, S>,
    everybody: Node<Census<S>, ContainerL, S>,
    bytes: Node<Outgoing<S>, ObjectL, S>,
    report: Node<Reports, ObjectL, S>,
}
/// A program's standard input, output and error.
pub(crate) type Stdio<S> = [Option<Ref<Stream<S>>>; 3];
struct Now<S: Sys> {
    /// Not the streams themselves, or it would keep them open.
    streams: [Option<Ref<Channel<S>>>; 3],
    /// The first one in its container. Until all of them are over.
    process: Option<Ref<Process<S>>>,
    /// How it was, from then on, until the host has been told.
    news: Option<News>,
    /// How many of its streams are empty.
    ///
    /// Bare: a count of streams.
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
    /// It has nothing to [`follow`](Job::follow) yet.
    pub(crate) fn new(
        at: &mut At<'_, Top>,
        kernel: &'static Kernel<S>,
        id: JobId,
    ) -> Result<Ref<Job<S>>, NoMemory> {
        let job = Job {
            id,
            requests: kernel.requests,
            now: Locked::new(Now {
                streams: [None, None, None],
                process: None,
                news: None,
                empty: 0,
            }),
            program: Node::new(),
            everybody: Node::new(),
            bytes: Node::new(),
            report: Node::new(),
        };
        Ref::new(at, kernel.jobs, job)
    }
    /// From here on it tells the host what becomes of the program, or why there is none. Nobody waits for that.
    pub(crate) fn follow(
        this: &Ref<Self>,
        at: &mut At<'_, Top>,
        stdio: &Stdio<S>,
        started: Result<Ref<Process<S>>, StartError>,
    ) {
        let channel = |end: &Option<Ref<Stream<S>>>| end.as_ref().map(|end| end.channel().clone());
        let streams = stdio.each_ref().map(channel);
        let process = started.as_ref().ok().cloned();
        this.now.with(at, |now, _| {
            now.streams = streams;
            now.process = process
        });
        match started {
            Ok(process) => {
                let members = &process.members;
                members.enrol(at, this, |job: &Self| &job.program, Want::Loaded)
            }
            Err(why) => Job::over(this, &mut at.lend(), News::NotStarted(why)),
        }
    }
    /// Ends the program of this job, and everybody that came from a fork in it. If there is no such job, it is over,
    /// and the host didn't know that yet.
    pub(crate) fn kill(at: &mut At<'_, Top>, kernel: &'static Kernel<S>, id: JobId) {
        let mut last = None;
        while let Some(job) = kernel.jobs.after(&mut at.lend(), last.as_ref()) {
            if job.id == id {
                let process = job.now.with(at, |now, _| now.process.clone());
                if let Some(process) = process {
                    process.container().end(at, Kill::Asked)
                }
                return;
            }
            last = Some(job)
        }
        check(
            !wrong!(FinishedJobIsAMistake),
            "a kill for a job that isn't there",
        )
    }
    /// For the idle check: each gate where it may wait.
    pub(crate) fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        let (process, last) = self.now.with(&mut idle.at(), |now, _| {
            let last = now.empty.checked_sub(1).and_then(|n| now.streams.get(n));
            (now.process.clone(), last.cloned().flatten())
        });
        if let Some(process) = process {
            idle.look(&process.members, &self.program)?;
            idle.look(&process.container().census, &self.everybody)?
        }
        if let Some(stream) = last {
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
        let too_early = matches!(news, News::NotStarted(_)) && wrong!(FailsBeforeTheOpens);
        if too_early || wrong!(ReportBeforeTheBytes) {
            return Job::report(this, at, news);
        }
        Job::empty_the_next(this, at)
    }
    fn empty_the_next(this: &Ref<Self>, at: &mut At<'_, Drain>) {
        let (next, news) = this.now.with(at, |now, _| {
            let streams = now.streams.iter().enumerate();
            let streams = streams.take(if wrong!(StderrIsForgotten) { 2 } else { 3 });
            let mut rest = streams.skip(now.empty);
            let next = if wrong!(EmptyOneOnly) && now.empty > 0 {
                None
            } else {
                rest.find_map(|(n, stream)| Some((n + 1, stream.clone()?)))
            };
            let next = next.map(|(empty, stream)| {
                now.empty = empty;
                stream
            });
            (next, now.news)
        });
        match next {
            Some(stream) => {
                let all = if wrong!(WaitsForTheLastEnd) {
                    u64::MAX
                } else {
                    stream.out.with(at, |out, _| out.written())
                };
                let all = all.saturating_sub(wrong!(OneByteLess).into());
                let bytes = &stream.out;
                bytes.enrol(at, this, |job: &Self| &job.bytes, OutWant::Taken(all))
            }
            None => Job::report(this, at, must(news, "a job is over, and nobody said how")),
        }
    }
    fn report(this: &Ref<Self>, at: &mut At<'_, Drain>, news: News) {
        if let News::Ended(end) = &news && end.how == carrick_wire::How::OutOfMemory { panic!("REC {}", carrick_mem::rec::Show) }
        let reports = &this.requests.reports;
        if wrong!(SecondReportIsLost) && !reports.with(at, |reports, _| reports.is_here()) {
            return;
        }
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
            Got::Closed(end) if wrong!(JobWaitsForTheFirst) => {
                Job::over(this, at, News::Ended(end))
            }
            Got::Closed(_) | Got::Sole(_) => stop("a job only waits until its program has loaded"),
        }
    }
}
impl<S: Sys> Observer<Census<S>> for Job<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, end: End) {
        Job::over(this, at, News::Ended(end))
    }
}
impl<S: Sys> Observer<Outgoing<S>> for Job<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: OutGot) {
        match got {
            OutGot::Taken => Job::empty_the_next(this, at),
            OutGot::Turn
            | OutGot::Full
            | OutGot::Room(_)
            | OutGot::Broken(_)
            | OutGot::ToSend(..)
            | OutGot::Over(..) => stop("a job only waits until its bytes are gone"),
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
                let census = &process.container().census;
                if wrong!(JobWaitsForTheFirst) {
                    let members = &process.members;
                    members.enrol(at, this, |job: &Self| &job.program, Want::Closed)
                } else if !wrong!(JobForgetsItsNextStep) {
                    census.enrol(at, this, |job: &Self| &job.everybody, ())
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

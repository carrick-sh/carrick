//! What the embedder has started, and hears of. A job is an object and not a thread: each step is a grant.
//!
//! | It is | It waits for | Then it sends |
//! |---|---|---|
//! | loading | `Loaded` at the process's gate | `Loaded` (or waits for the process to leave if loading failed) |
//! | running | the last process of its container to leave | |
//! | emptying | `LetGo` on its input (and on every stream of a failed launch), and `Taken` on each output of a program that ran | |
//! | reporting | the one slot for reports | `Ended`, or why there's no program |
//!
//! If there is no process at all, it drains the launch's own stream holds and empties at once. Nothing was written then,
//! but every stream has to be opened, closed and freed before the host hears `NotStarted`.
#![deny(clippy::todo)]
use crate::{
    AllIdle, Ask, Census, Channel, Finding, Flow, FlowGot, InFlight, Kernel, Kill, OutGot,
    OwnedSlot, Process, Requests, Stream, ThisCpu,
    drain::drain_quietly,
    host::Reports,
    process::{Got, Members, Want},
};
use carrick_mem::{Pooled, Ref, Sys, TakeError};
use carrick_sync::{
    At, ContainerL, Drain, Law, Level, Locked, MembersL, Node, ObjectL, Observer, Top,
};
use carrick_wire::{End, JobId, News, Request, StartError, check, must, stop, wrong};

pub(crate) struct Job<S: Sys> {
    id: JobId,
    requests: &'static Requests<S>,
    now: Locked<Now<S>, ObjectL, S>,
    program: Node<Members<S>, MembersL, S>,
    everybody: Node<Census<S>, ContainerL, S>,
    bytes: Node<Flow<S>, ObjectL, S>,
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
    ) -> Result<Ref<Job<S>>, TakeError> {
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
    ///
    /// The launch's own hold on the streams ends here, before the job waits for anything. While it lasts, an input looks as if some
    /// other program still had it, and the job wouldn't wait for its `Close`.
    pub(crate) fn follow(
        this: &Ref<Self>,
        at: &mut At<'_, Top>,
        stdio: Stdio<S>,
        started: Result<Ref<Process<S>>, StartError>,
    ) {
        let streams = stdio.map(|end| end.map(|end| end.channel().clone()));
        let process = started.as_ref().ok().cloned();
        this.now.with(at, |now, _| {
            now.streams = streams;
            now.process = process
        });
        // Dropping `stdio` (and any failed `Roles`/`Process`) only queues deferred `Pooled::last` runs. Drain them
        // before waiting on any stream so `Stream::last` marks `hung_up` first.
        if !wrong!(FollowDoesntDrain) {
            drain_quietly::<S>(&mut at.lend());
        }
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
        if let Some(process) =
            Job::program_of(at, kernel, |job| job == id || wrong!(AKillTakesTheFirst))
        {
            process.container().end(at, Kill::Asked)
        }
    }
    /// Asks the program of this job, which decides what comes of it. If there is no such job, it's as for a kill.
    pub(crate) fn ask(at: &mut At<'_, Top>, kernel: &'static Kernel<S>, id: JobId, what: Ask) {
        if let Some(process) =
            Job::program_of(at, kernel, |job| job == id || wrong!(TheFirstIsAsked))
        {
            process.role().ask(at, what)
        }
    }
    /// Of the job that is meant. `None` if it never started, or is over.
    fn program_of(
        at: &mut At<'_, Top>,
        kernel: &'static Kernel<S>,
        is_meant: impl Fn(JobId) -> bool,
    ) -> Option<Ref<Process<S>>> {
        let mut last = None;
        while let Some(job) = kernel.jobs.after(&mut at.lend(), last.as_ref()) {
            if is_meant(job.id) {
                return job.now.with(at, |now, _| now.process.clone());
            }
            last = Some(job)
        }
        check(
            !wrong!(FinishedJobIsAMistake),
            "a kill for a job that isn't there",
        );
        None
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
            idle.look(&stream.gate, &self.bytes)?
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
        let (done, next, news) = this.now.with(at, |now, _| {
            // Drop the finished stream's channel before reporting. On a failed launch, `FlowWant::Freed`
            // has already waited for `Channel::release` to return the stream's number, slots and ring
            // buffer, so an immediate relaunch at the stream or memory limit succeeds even if another
            // CPU still holds a reference to the empty `Channel` struct for a moment.
            let done = if wrong!(JobKeepsStreamsUntilReported) {
                None
            } else {
                now.empty
                    .checked_sub(1)
                    .and_then(|n| now.streams.get_mut(n))
                    .and_then(Option::take)
            };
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
            (done, next, now.news)
        });
        drop(done);
        let news = must(news, "a job is over, and nobody said how");
        match next {
            Some(stream) => {
                let want = stream.gate.with(at, |flow, _| flow.last_want(news));
                (stream.gate).enrol(at, this, |job: &Self| &job.bytes, want)
            }
            None => Job::report(this, at, news),
        }
    }
    fn report(this: &Ref<Self>, at: &mut At<'_, Drain>, news: News) {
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
            Got::Loaded(Err(why)) if !wrong!(FailedLoadReportsEarly) => {
                // Wait until the failing process has freed its space, closed its role's streams, and left its container.
                let process = this.now.with(at, |now, _| {
                    now.news = Some(News::NotStarted(why));
                    now.process.clone()
                });
                let process = must(process, "a job that loads has a process");
                let census = &process.container().census;
                census.enrol(at, this, |job: &Self| &job.everybody, ())
            }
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
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, end: Option<End>) {
        let end = must(end, "a job waits for a process that never came");
        let failed = this.now.with(at, |now, _| now.news);
        Job::over(this, at, failed.unwrap_or(News::Ended(end)))
    }
}
impl<S: Sys> Observer<Flow<S>> for Job<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: FlowGot) {
        match got {
            FlowGot::Out(OutGot::Taken) | FlowGot::LetGo => Job::empty_the_next(this, at),
            FlowGot::Out(_) | FlowGot::ToAsk(_) | FlowGot::In(_) | FlowGot::Seen(_) => {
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
                let census = &process.container().census;
                if wrong!(JobWaitsForTheFirst) {
                    let members = &process.members;
                    members.enrol(at, this, |job: &Self| &job.program, Want::Closed)
                } else if !wrong!(JobForgetsItsNextStep) {
                    census.enrol(at, this, |job: &Self| &job.everybody, ())
                }
            }
            News::NotStarted(_) | News::Ended(_) => this.now.with(at, |now, _| now.news = None),
        }
    }
}

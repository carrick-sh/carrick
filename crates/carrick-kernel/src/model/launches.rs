//! A launch that fails closes its streams and frees them before the host hears `NotStarted` (#5043).
//!
//! Each scenario drives the real `Job`, `Stream`, `Channel`, `Process`, `Container` and `HostPort` code with a minimal
//! personality whose `ProcessRole` holds `stdio` until `ProcessRole::ending`, as Linux's and the toy's do.
use super::{
    machine::{
        beside, join_all, kernel, nothing_is_left, reach, reply, run_the_first, runs, start,
        take_requests, use_host, wait_for,
    },
    platform::{Loom, World, top, whole},
};
use crate::{
    AllIdle, Ask, Cx, Exiting, Finding, Kernel, Kinds, LastOut, Launch, Named, Personality,
    ProcessRole, Roles, StallReport, Stream, ThreadRole, Trouble, Way, drain_here,
    job::{Job, Stdio},
};
use carrick_mem::{Bytes, Pool, Pooled, Ref, Sys, TakeError, as_dyn};
use carrick_sync::{Alerts, At, Drain, Gate, Law, Level, Locked, ObjectL, State, Top, Until};
use carrick_wire::{
    End, HostError, JobId, News, Offer, PersonalityName, Reply, Request, StartError, StreamId,
};
use std::{boxed::Box, mem::take};

scenarios! {
    load_fails_input = load_fails::<true, false, SHIPS>, Some(3), Some(3);
    load_fails_output = load_fails::<false, false, SHIPS>, Some(3), Some(3);
    open_refused_input = load_fails::<true, true, SHIPS>, Some(3), Some(3);
    open_refused_output = load_fails::<false, true, SHIPS>, Some(3), Some(3);
    load_fails_two_streams = load_fails_two::<SHIPS>, Some(3), Some(3);
    kill_during_load_wait = kill_in_load::<SHIPS>, Some(3), Some(3);
    refused_open_frees_stream_before_report = refused_open_immediate_check::<SHIPS>, Some(3), Some(3);
    admit_fails_input = follow_fails::<true, false, SHIPS>, None, None;
    admit_fails_output = follow_fails::<false, false, SHIPS>, None, None;
    launch_fails_after_admit_input = follow_fails::<true, true, SHIPS>, None, None;
    launch_fails_after_admit_output = follow_fails::<false, true, SHIPS>, None, None;
    a_stop_comes_before_its_number = a_stop_comes_before_its_number::<SHIPS>, Some(3), Some(3);
}

const PROBE: PersonalityName = PersonalityName::of(b"probe");
const ADMIT_FAILS: u8 = 0;
const LOAD_FAILS: u8 = 1;
/// It never comes that far.
const DONT_LOAD: u8 = LOAD_FAILS;
const WAIT_IN_LOAD: u8 = 2;
const DONE: Reply = Reply {
    count: 0,
    error: None,
};
const REFUSED: Reply = Reply {
    count: 0,
    error: Some(HostError::Closed),
};

struct Never;
impl State for Never {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "a launch that waits";
    fn ready(&self, _: &(), (): &()) -> bool {
        false
    }
    fn take(&mut self, _: &(), (): &()) {}
}
struct Probe<S: Sys> {
    roles: Pool<ProbeRole<S>>,
    never: Gate<Never, ObjectL, S>,
}
struct Held<S: Sys>(Stdio<S>);
impl<S: Sys> Law for Held<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
struct ProbeRole<S: Sys> {
    probe: &'static Probe<S>,
    stdio: Locked<Held<S>, ObjectL, S>,
}
impl<S: Sys> Pooled for ProbeRole<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Named for Probe<S> {
    const NAME: PersonalityName = PROBE;
}
impl<S: Sys> Personality<S> for Probe<S> {
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let kind = what.payload.first().copied().expect("one byte of payload");
        if kind == ADMIT_FAILS {
            return Err(StartError::BadProgram);
        }
        let role = Ref::new(
            at,
            &self.roles,
            ProbeRole {
                probe: self,
                stdio: Locked::new(Held(what.stdio.clone())),
            },
        )?;
        Ok(Roles {
            process: as_dyn!(role.clone(), dyn ProcessRole<S>),
            thread: as_dyn!(role, dyn ThreadRole<S>),
        })
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
}
impl<S: Sys> ProcessRole<S> for ProbeRole<S> {
    fn ending(&self, last: &mut LastOut<'_, S>, _: End) {
        let old = self.stdio.with(&mut last.at(), |held, _| take(&mut held.0));
        drop(old);
    }
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, _: &mut StallReport) {}
}
impl<S: Sys> ThreadRole<S> for ProbeRole<S> {
    fn load(&self, cx: &mut Cx<'_, S>, payload: &Bytes<S>) -> Result<(), StartError> {
        if payload.first() == Some(&WAIT_IN_LOAD) {
            let _ = self
                .probe
                .never
                .wait(&mut cx.at, &cx.me, (), Until::default());
        }
        Err(StartError::BadProgram)
    }
    fn syscall(&self, _: &mut Cx<'_, S>, _: u16) {
        unreachable!("no program runs")
    }
    fn trouble(&self, _: &mut Cx<'_, S>, _: Trouble) {
        unreachable!("no program runs")
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        unreachable!("no program runs")
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}

fn add<S: Sys>(kinds: &mut Kinds<S>, at: &mut At<'_, Top>) -> Result<(), TakeError> {
    kinds.add(
        at,
        Probe {
            roles: Pool::new::<S>(),
            never: Gate::new(Never),
        },
    )
}
fn open_one<const INPUT: bool, const SHIPS: bool>(
    kernel: &'static Kernel<Loom<SHIPS>>,
) -> Stdio<Loom<SHIPS>> {
    let way = if INPUT { Way::In } else { Way::Out };
    let stream = Stream::open(&mut top(), kernel, Offer(1), way).expect("a stream");
    if INPUT {
        [Some(stream), None, None]
    } else {
        [None, Some(stream), None]
    }
}
fn payload<const SHIPS: bool>(kind: u8) -> Ref<Bytes<Loom<SHIPS>>> {
    let at = &mut top();
    Bytes::new(at, &[kind])
        .and_then(|bytes| bytes.share(at))
        .expect("room")
}

/// The machine stops while somebody launches a program. That one gets no number any more, so nobody ever comes to its container. The control
/// thread may have found that, and waits for the last one to leave.
fn a_stop_comes_before_its_number<const SHIPS: bool>() {
    start::<SHIPS>(add);
    use_host();
    let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
    runs(world.me(0));
    let kernel = kernel::<SHIPS>();
    kernel.end_all(&mut top());
    let what = Launch {
        payload: payload::<SHIPS>(DONT_LOAD),
        stdio: [None, None, None],
        image: None,
        most_threads: None,
    };
    beside::<SHIPS>(move || {
        let started = kernel.launch(&mut top(), PROBE, what);
        assert_eq!(started.err(), Some(StartError::Killed), "after a stop");
        drain_here::<Loom<SHIPS>>(&mut top().lend())
    });
    kernel.waits_for_the_last(&mut top(), &world.me(0));
    join_all::<SHIPS>();
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    nothing_is_left::<SHIPS>()
}

/// `Job::follow` and the host's answer to `Open` meet the loading thread failing `load` on another CPU.
/// The host must see `Open`, then `Close`, then `Report(NotStarted)` (or `Open`, then `Report` if `Open` was refused),
/// with all streams and channels already gone before `Report` is answered.
fn load_fails<const INPUT: bool, const REFUSE_OPEN: bool, const SHIPS: bool>() {
    start::<SHIPS>(add);
    use_host();
    let kernel = kernel::<SHIPS>();
    let job = Job::new(&mut top(), kernel, JobId(1)).expect("a job");
    let stdio = open_one::<INPUT, SHIPS>(kernel);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    let opened = take_requests();
    assert_eq!(opened.len(), 1, "one Open: {opened:?}");
    let (open_cpu, open_slot, open_req) = opened[0];
    assert!(
        matches!(
            open_req,
            Request::Open {
                offer: Offer(1),
                ..
            }
        ),
        "expected Open, got {open_req:?}"
    );
    let what = Launch {
        payload: payload::<SHIPS>(LOAD_FAILS),
        stdio: stdio.clone(),
        image: None,
        most_threads: None,
    };
    let process = kernel
        .launch(&mut top(), PROBE, what)
        .expect("launch starts");

    beside::<SHIPS>(|| {
        run_the_first::<SHIPS>();
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
        reach::<SHIPS>(3);
        wait_for::<SHIPS>(4);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });

    Job::follow(&job, &mut top(), stdio, Ok(process));
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    // While the load fails on CPU 1. If the host refuses, the channel may lose its last [`Ref`] on either of the two. That count isn't loom's,
    // so this shows no order that only the count gives. What both sides look at is under the channel's gate, and loom sees that.
    reply(
        open_cpu,
        open_slot,
        if REFUSE_OPEN { REFUSED } else { DONE },
    );
    drain_here::<Loom<SHIPS>>(&mut top().lend());

    wait_for::<SHIPS>(1);
    drain_here::<Loom<SHIPS>>(&mut top().lend());

    let after_open = take_requests();
    if REFUSE_OPEN {
        assert_eq!(
            after_open.len(),
            1,
            "refused Open should go straight to Report without Close: {after_open:?}"
        );
        let (rep_cpu, rep_slot, rep_req) = after_open[0];
        assert_eq!(
            rep_req,
            Request::Report {
                job: JobId(1),
                news: News::NotStarted(StartError::BadProgram),
            }
        );
        assert_eq!(
            kernel.requests.streams.live(),
            0,
            "stream still alive when NotStarted arrived"
        );
        assert_eq!(
            kernel.channels.live(),
            0,
            "channel still alive when NotStarted arrived"
        );
        reply(rep_cpu, rep_slot, DONE);
        reach::<SHIPS>(2);
        wait_for::<SHIPS>(3);
        reach::<SHIPS>(4);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    } else {
        assert_eq!(
            after_open.len(),
            1,
            "expected only Close before it is answered (Report arrived too early): {after_open:?}"
        );
        let (close_cpu, close_slot, close_req) = after_open[0];
        assert!(
            matches!(close_req, Request::Close { after: 1, .. }),
            "expected Close before Report, got {close_req:?}"
        );
        reply(close_cpu, close_slot, DONE);
        reach::<SHIPS>(2);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
        wait_for::<SHIPS>(3);
        drain_here::<Loom<SHIPS>>(&mut top().lend());

        let after_close = take_requests();
        assert_eq!(
            after_close.len(),
            1,
            "expected Report after Close was answered: {after_close:?}"
        );
        let (rep_cpu, rep_slot, rep_req) = after_close[0];
        assert_eq!(
            rep_req,
            Request::Report {
                job: JobId(1),
                news: News::NotStarted(StartError::BadProgram),
            }
        );
        assert_eq!(
            kernel.requests.streams.live(),
            0,
            "stream still alive when NotStarted arrived"
        );
        assert_eq!(
            kernel.channels.live(),
            0,
            "channel still alive when NotStarted arrived"
        );
        reply(rep_cpu, rep_slot, DONE);
        reach::<SHIPS>(4);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    }
    join_all::<SHIPS>();
    drop(job);
    nothing_is_left::<SHIPS>()
}

/// Two streams (input and output) on a failing launch: `Report(NotStarted)` must wait until both
/// `Close`s have been sent and answered, even while one `Close` is answered and the other isn't.
fn load_fails_two<const SHIPS: bool>() {
    start::<SHIPS>(add);
    use_host();
    let kernel = kernel::<SHIPS>();
    let job = Job::new(&mut top(), kernel, JobId(1)).expect("a job");
    let stdin = Stream::open(&mut top(), kernel, Offer(1), Way::In).expect("stdin");
    let stdout = Stream::open(&mut top(), kernel, Offer(2), Way::Out).expect("stdout");
    let stdio = [Some(stdin), Some(stdout), None];
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    let opened = take_requests();
    assert_eq!(opened.len(), 2, "two Opens: {opened:?}");
    let what = Launch {
        payload: payload::<SHIPS>(LOAD_FAILS),
        stdio: stdio.clone(),
        image: None,
        most_threads: None,
    };
    let process = kernel
        .launch(&mut top(), PROBE, what)
        .expect("launch starts");

    beside::<SHIPS>(|| {
        run_the_first::<SHIPS>();
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
        reach::<SHIPS>(3);
        wait_for::<SHIPS>(4);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });

    Job::follow(&job, &mut top(), stdio, Ok(process));
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    for (cpu, slot, req) in opened {
        assert!(matches!(req, Request::Open { .. }), "got {req:?}");
        reply(cpu, slot, DONE);
    }
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    wait_for::<SHIPS>(1);
    drain_here::<Loom<SHIPS>>(&mut top().lend());

    let closes = take_requests();
    assert_eq!(
        closes.len(),
        2,
        "expected both Closes before Report (Report arrived too early): {closes:?}"
    );
    for (_, _, req) in &closes {
        assert!(matches!(req, Request::Close { after: 1, .. }), "{req:?}");
    }
    // Answer only the first Close: Report must still wait for the second Close.
    let (c0, s0, _) = closes[0];
    let (c1, s1, _) = closes[1];
    reply(c0, s0, DONE);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    assert_eq!(
        take_requests(),
        [],
        "Report arrived while second Close was still unanswered"
    );

    reply(c1, s1, DONE);
    reach::<SHIPS>(2);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    wait_for::<SHIPS>(3);
    drain_here::<Loom<SHIPS>>(&mut top().lend());

    let reported = take_requests();
    assert_eq!(reported.len(), 1, "expected Report: {reported:?}");
    let (rep_cpu, rep_slot, rep_req) = reported[0];
    assert_eq!(
        rep_req,
        Request::Report {
            job: JobId(1),
            news: News::NotStarted(StartError::BadProgram),
        }
    );
    assert_eq!(kernel.requests.streams.live(), 0);
    assert_eq!(kernel.channels.live(), 0);
    reply(rep_cpu, rep_slot, DONE);
    reach::<SHIPS>(4);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    join_all::<SHIPS>();
    drop(job);
    nothing_is_left::<SHIPS>()
}

/// A launch waiting in `load` is killed from another CPU: its output stream must close and be
/// answered before `Report(NotStarted(Killed))` goes out.
fn kill_in_load<const SHIPS: bool>() {
    start::<SHIPS>(add);
    use_host();
    let kernel = kernel::<SHIPS>();
    let job = Job::new(&mut top(), kernel, JobId(1)).expect("a job");
    let stdio = open_one::<false, SHIPS>(kernel);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    let opened = take_requests();
    assert_eq!(opened.len(), 1, "one Open: {opened:?}");
    let (open_cpu, open_slot, _) = opened[0];
    let what = Launch {
        payload: payload::<SHIPS>(WAIT_IN_LOAD),
        stdio: stdio.clone(),
        image: None,
        most_threads: None,
    };
    let process = kernel
        .launch(&mut top(), PROBE, what)
        .expect("launch starts");

    beside::<SHIPS>(|| {
        run_the_first::<SHIPS>();
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
        reach::<SHIPS>(3);
        wait_for::<SHIPS>(4);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });

    Job::follow(&job, &mut top(), stdio, Ok(process));
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    reply(open_cpu, open_slot, DONE);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    Job::kill(&mut top(), kernel, JobId(1));
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    wait_for::<SHIPS>(1);
    drain_here::<Loom<SHIPS>>(&mut top().lend());

    let closes = take_requests();
    assert_eq!(
        closes.len(),
        1,
        "expected only Close before it is answered (Report arrived too early): {closes:?}"
    );
    let (close_cpu, close_slot, close_req) = closes[0];
    assert!(
        matches!(close_req, Request::Close { after: 1, .. }),
        "expected Close, got {close_req:?}"
    );
    reply(close_cpu, close_slot, DONE);
    reach::<SHIPS>(2);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    wait_for::<SHIPS>(3);
    drain_here::<Loom<SHIPS>>(&mut top().lend());

    let reported = take_requests();
    assert_eq!(reported.len(), 1, "expected Report: {reported:?}");
    let (rep_cpu, rep_slot, rep_req) = reported[0];
    assert_eq!(
        rep_req,
        Request::Report {
            job: JobId(1),
            news: News::NotStarted(StartError::Killed),
        }
    );
    assert_eq!(kernel.requests.streams.live(), 0);
    assert_eq!(kernel.channels.live(), 0);
    reply(rep_cpu, rep_slot, DONE);
    reach::<SHIPS>(4);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    join_all::<SHIPS>();
    drop(job);
    nothing_is_left::<SHIPS>()
}

/// On two CPUs, CPU 0 handles a refused `Open` while CPU 1 runs `Job::follow` for a failed launch
/// and inspects requests directly without waiting for CPU 0 to finish draining. As soon as
/// `Report(NotStarted)` is visible, stream 0's number must already be free so a relaunch at the
/// stream limit succeeds.
fn refused_open_immediate_check<const SHIPS: bool>() {
    start::<SHIPS>(add);
    use_host();
    let kernel = kernel::<SHIPS>();
    let job = Job::new(&mut top(), kernel, JobId(1)).expect("a job");
    let stdio = open_one::<false, SHIPS>(kernel);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    let opened = take_requests();
    assert_eq!(opened.len(), 1, "one Open: {opened:?}");
    let (open_cpu, open_slot, _) = opened[0];
    let what = Launch {
        payload: payload::<SHIPS>(ADMIT_FAILS),
        stdio: stdio.clone(),
        image: None,
        most_threads: None,
    };
    let started = kernel.launch(&mut top(), PROBE, what);
    assert_eq!(started.as_ref().err(), Some(&StartError::BadProgram));
    reply(open_cpu, open_slot, REFUSED);

    let other_job = job.clone();
    beside::<SHIPS>(move || {
        Job::follow(&other_job, &mut top(), stdio, started);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
        let seen = take_requests();
        for (rep_cpu, rep_slot, req) in seen {
            assert_eq!(
                req,
                Request::Report {
                    job: JobId(1),
                    news: News::NotStarted(StartError::BadProgram),
                }
            );
            let (id, _slots) = kernel
                .requests
                .take_stream(&mut top())
                .expect("stream id available");
            assert_eq!(
                id,
                StreamId(0),
                "stream 0 still in use when NotStarted arrived on the other CPU"
            );
            kernel.requests.give_stream(&mut top(), id);
            reply(rep_cpu, rep_slot, DONE);
        }
        reach::<SHIPS>(1);
        wait_for::<SHIPS>(2);
        drain_here::<Loom<SHIPS>>(&mut top().lend());
    });

    drain_here::<Loom<SHIPS>>(&mut top().lend());
    wait_for::<SHIPS>(1);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    for (rep_cpu, rep_slot, req) in take_requests() {
        assert_eq!(
            req,
            Request::Report {
                job: JobId(1),
                news: News::NotStarted(StartError::BadProgram),
            }
        );
        let (id, _slots) = kernel
            .requests
            .take_stream(&mut top())
            .expect("stream id available");
        assert_eq!(
            id,
            StreamId(0),
            "stream 0 still in use when NotStarted arrived"
        );
        kernel.requests.give_stream(&mut top(), id);
        reply(rep_cpu, rep_slot, DONE);
    }
    reach::<SHIPS>(2);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    join_all::<SHIPS>();
    drop(job);
    nothing_is_left::<SHIPS>()
}

/// `admit` fails (`AFTER_ADMIT == false`) or `Kernel::launch` fails after `admit` cloned `stdio` into `Roles`
/// (`AFTER_ADMIT == true`, via `end_all`), with `Open` already answered before `Job::follow`.
fn follow_fails<const INPUT: bool, const AFTER_ADMIT: bool, const SHIPS: bool>() {
    start::<SHIPS>(add);
    use_host();
    let kernel = kernel::<SHIPS>();
    let job = Job::new(&mut top(), kernel, JobId(1)).expect("a job");
    let stdio = open_one::<INPUT, SHIPS>(kernel);
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    let opened = take_requests();
    assert_eq!(opened.len(), 1, "one Open: {opened:?}");
    let (open_cpu, open_slot, open_req) = opened[0];
    assert!(matches!(
        open_req,
        Request::Open {
            offer: Offer(1),
            ..
        }
    ));
    reply(open_cpu, open_slot, DONE);
    drain_here::<Loom<SHIPS>>(&mut top().lend());

    if AFTER_ADMIT {
        kernel.end_all(&mut top());
    }
    let what = Launch {
        payload: payload::<SHIPS>(if AFTER_ADMIT { LOAD_FAILS } else { ADMIT_FAILS }),
        stdio: stdio.clone(),
        image: None,
        most_threads: None,
    };
    let expected = if AFTER_ADMIT {
        StartError::Killed
    } else {
        StartError::BadProgram
    };
    let started = kernel.launch(&mut top(), PROBE, what);
    assert_eq!(started.as_ref().err(), Some(&expected));

    Job::follow(&job, &mut top(), stdio, started);
    drain_here::<Loom<SHIPS>>(&mut top().lend());

    let after_follow = take_requests();
    assert_eq!(
        after_follow.len(),
        1,
        "expected only Close before it is answered (Report arrived too early): {after_follow:?}"
    );
    let (close_cpu, close_slot, close_req) = after_follow[0];
    assert!(
        matches!(close_req, Request::Close { after: 1, .. }),
        "expected Close before Report, got {close_req:?}"
    );
    reply(close_cpu, close_slot, DONE);
    drain_here::<Loom<SHIPS>>(&mut top().lend());

    let after_close = take_requests();
    assert_eq!(
        after_close.len(),
        1,
        "expected Report after Close was answered: {after_close:?}"
    );
    let (rep_cpu, rep_slot, rep_req) = after_close[0];
    assert_eq!(
        rep_req,
        Request::Report {
            job: JobId(1),
            news: News::NotStarted(expected),
        }
    );
    assert_eq!(
        kernel.requests.streams.live(),
        0,
        "stream still alive when NotStarted arrived"
    );
    assert_eq!(
        kernel.channels.live(),
        0,
        "channel still alive when NotStarted arrived"
    );
    reply(rep_cpu, rep_slot, DONE);
    drain_here::<Loom<SHIPS>>(&mut top().lend());

    drop(job);
    nothing_is_left::<SHIPS>()
}

//! A launch that fails closes its streams and frees them before the host hears `NotStarted` (#5043).
//!
//! Each scenario drives the real `Job`, `Stream`, `Channel`, `Process`, `Container` and `HostPort` code with a minimal
//! personality whose `ProcessRole` holds `stdio` until `ProcessRole::ending`, as Linux's and the toy's do.
use super::{
    machine::{
        beside, join_all, kernel, nothing_is_left, reach, reply, run_the_first, start,
        take_requests, use_host, wait_for,
    },
    platform::{Loom, top, whole},
};
use crate::{
    AllIdle, Ask, Cx, Exiting, Finding, Kernel, Kinds, LastOut, Launch, Personality, ProcessRole,
    Roles, StallReport, Stream, ThreadRole, Trouble, Way, drain_here,
    job::{Job, Stdio},
};
use carrick_mem::{Bytes, NoMemory, Pool, Pooled, Ref, Sys, as_dyn};
use carrick_sync::{Alerts, At, Drain, Law, Level, Locked, ObjectL, Top};
use carrick_wire::{
    End, HostError, JobId, News, Offer, PersonalityName, Reply, Request, StartError,
};
use std::mem::replace;

scenarios! {
    load_fails_input = load_fails::<true, false, ONE>, Some(2);
    load_fails_output = load_fails::<false, false, ONE>, Some(2);
    open_refused_input = load_fails::<true, true, ONE>, Some(2);
    open_refused_output = load_fails::<false, true, ONE>, Some(2);
    admit_fails_input = follow_fails::<true, false, ONE>, None;
    admit_fails_output = follow_fails::<false, false, ONE>, None;
    launch_fails_after_admit_input = follow_fails::<true, true, ONE>, None;
    launch_fails_after_admit_output = follow_fails::<false, true, ONE>, None;
}

const PROBE: PersonalityName = PersonalityName::of(b"probe");
const ADMIT_FAILS: u8 = 0;
const LOAD_FAILS: u8 = 1;
const DONE: Reply = Reply {
    count: 0,
    error: None,
};
const REFUSED: Reply = Reply {
    count: 0,
    error: Some(HostError::Closed),
};

struct Probe<S: Sys> {
    roles: Pool<ProbeRole<S>>,
}
struct Held<S: Sys>(Stdio<S>);
impl<S: Sys> Law for Held<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
struct ProbeRole<S: Sys> {
    stdio: Locked<Held<S>, ObjectL, S>,
}
impl<S: Sys> Pooled for ProbeRole<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Personality<S> for Probe<S> {
    fn name(&self) -> PersonalityName {
        PROBE
    }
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
        let none = [None, None, None];
        let old = self
            .stdio
            .with(&mut last.at(), |held, _| replace(&mut held.0, none));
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
    fn load(&self, _: &mut Cx<'_, S>, _: &Launch<S>) -> Result<(), StartError> {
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

fn add<S: Sys>(kinds: &mut Kinds<S>, at: &mut At<'_, Top>) -> Result<(), NoMemory> {
    kinds.add(
        at,
        Probe {
            roles: Pool::new::<S>(),
        },
    )
}
fn open_one<const INPUT: bool, const ONE: bool>(
    kernel: &'static Kernel<Loom<ONE>>,
) -> Stdio<Loom<ONE>> {
    let way = if INPUT { Way::In } else { Way::Out };
    let stream = Stream::open(&mut top(), kernel, Offer(1), way).expect("a stream");
    if INPUT {
        [Some(stream), None, None]
    } else {
        [None, Some(stream), None]
    }
}
fn payload<const ONE: bool>(kind: u8) -> Ref<Bytes<Loom<ONE>>> {
    let at = &mut top();
    Bytes::new(at, &[kind])
        .and_then(|bytes| bytes.share(at))
        .expect("room")
}

/// `Job::follow` and the host's answer to `Open` meet the loading thread failing `load` on another CPU.
/// The host must see `Open`, then `Close`, then `Report(NotStarted)` (or `Open`, then `Report` if `Open` was refused),
/// with all streams and channels already gone before `Report` is answered.
fn load_fails<const INPUT: bool, const REFUSE_OPEN: bool, const ONE: bool>() {
    start::<ONE>(add);
    use_host();
    let kernel = kernel::<ONE>();
    let job = Job::new(&mut top(), kernel, JobId(1)).expect("a job");
    let stdio = open_one::<INPUT, ONE>(kernel);
    drain_here::<Loom<ONE>>(&mut top().lend());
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
        personality: PROBE,
        payload: payload::<ONE>(LOAD_FAILS),
        stdio: stdio.clone(),
        image: None,
    };
    let process = kernel.launch(&mut top(), what).expect("launch starts");

    beside::<ONE>(|| {
        run_the_first::<ONE>();
        reach::<ONE>(1);
        wait_for::<ONE>(2);
        drain_here::<Loom<ONE>>(&mut top().lend());
        reach::<ONE>(3);
        wait_for::<ONE>(4);
        drain_here::<Loom<ONE>>(&mut top().lend());
    });

    Job::follow(&job, &mut top(), stdio, Ok(process));
    drain_here::<Loom<ONE>>(&mut top().lend());
    // In `many` mode (`!ONE`), `carrick-mem::Ref`'s non-loom atomics aren't visible to Loom's vector clock when
    // `Channel::asking` runs on one CPU and `Channel::drop` (`Node::drop -> last_look`) runs on the other (see
    // `model/mod.rs` and `machine.rs::unused_stack`). In `one` mode (`ONE`, matching the kernel that ships), we race
    // `reply(REFUSED)` directly against `load` failing on CPU 1; in `many` mode we let CPU 1 finish `run_the_first`
    // first so `Channel::asking` and `Channel::drop` meet on CPU 0.
    if !REFUSE_OPEN || ONE {
        reply(
            open_cpu,
            open_slot,
            if REFUSE_OPEN { REFUSED } else { DONE },
        );
        drain_here::<Loom<ONE>>(&mut top().lend());
    }

    wait_for::<ONE>(1);
    if REFUSE_OPEN && !ONE {
        reply(open_cpu, open_slot, REFUSED);
    }
    drain_here::<Loom<ONE>>(&mut top().lend());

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
        reach::<ONE>(2);
        wait_for::<ONE>(3);
        reach::<ONE>(4);
        drain_here::<Loom<ONE>>(&mut top().lend());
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
        reach::<ONE>(2);
        drain_here::<Loom<ONE>>(&mut top().lend());
        wait_for::<ONE>(3);
        drain_here::<Loom<ONE>>(&mut top().lend());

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
        reach::<ONE>(4);
        drain_here::<Loom<ONE>>(&mut top().lend());
    }
    join_all::<ONE>();
    drop(job);
    nothing_is_left::<ONE>()
}

/// `admit` fails (`AFTER_ADMIT == false`) or `Kernel::launch` fails after `admit` cloned `stdio` into `Roles`
/// (`AFTER_ADMIT == true`, via `end_all`), with `Open` already answered before `Job::follow`.
fn follow_fails<const INPUT: bool, const AFTER_ADMIT: bool, const ONE: bool>() {
    start::<ONE>(add);
    use_host();
    let kernel = kernel::<ONE>();
    let job = Job::new(&mut top(), kernel, JobId(1)).expect("a job");
    let stdio = open_one::<INPUT, ONE>(kernel);
    drain_here::<Loom<ONE>>(&mut top().lend());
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
    drain_here::<Loom<ONE>>(&mut top().lend());

    if AFTER_ADMIT {
        kernel.end_all(&mut top());
    }
    let what = Launch {
        personality: PROBE,
        payload: payload::<ONE>(if AFTER_ADMIT { LOAD_FAILS } else { ADMIT_FAILS }),
        stdio: stdio.clone(),
        image: None,
    };
    let expected = if AFTER_ADMIT {
        StartError::Killed
    } else {
        StartError::BadProgram
    };
    let started = kernel.launch(&mut top(), what);
    assert_eq!(started.as_ref().err(), Some(&expected));

    Job::follow(&job, &mut top(), stdio, started);
    drain_here::<Loom<ONE>>(&mut top().lend());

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
    drain_here::<Loom<ONE>>(&mut top().lend());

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
    drain_here::<Loom<ONE>>(&mut top().lend());

    drop(job);
    nothing_is_left::<ONE>()
}

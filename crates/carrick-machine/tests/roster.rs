//! The start sequence, with threads and no CPUs.
use carrick_machine::{CpuCount, CpuError, CpuId, Roster, StartAborted};
use std::{
    io,
    sync::mpsc::{RecvTimeoutError, channel},
    thread,
    time::Duration,
};

const CPUS: u32 = 4;
/// How long a thread that must wait is given to come back too early.
const TOO_EARLY: Duration = Duration::from_millis(200);

#[test]
fn run_needs_every_cpu_bound() {
    let (roster, mut seats) = Roster::new(CpuCount::new(CPUS).unwrap());
    let ids: Vec<_> = seats.iter().map(|seat| seat.id()).collect();
    assert_eq!(ids, (0..CPUS).map(CpuId).collect::<Vec<_>>());
    let late = seats.pop().unwrap();
    let (bound, news) = channel();
    let early = thread::scope(|s| {
        for seat in seats {
            let (bound, roster) = (bound.clone(), &roster);
            s.spawn(move || {
                let seated = seat.sit();
                let sealed = roster.all_bound().expect("every CPU was bound");
                bound.send(seated.id()).unwrap();
                roster.all_left(sealed);
            });
        }
        let early = news.recv_timeout(TOO_EARLY);
        let _here = late.sit();
        let sealed = roster.all_bound().expect("every CPU was bound");
        roster.all_left(sealed);
        early
    });
    // Checked out here, because a panic in there would leave the other threads waiting.
    assert_eq!(early, Err(RecvTimeoutError::Timeout), "ran before CPU 3");
    assert_eq!(news.try_iter().count(), CPUS as usize - 1);
    assert!(roster.failure().is_none());
}

#[test]
fn nobody_leaves_before_the_last_cpu_stops() {
    let (roster, seats) = Roster::new(CpuCount::new(CPUS).unwrap());
    let (left, news) = channel();
    let early = thread::scope(|s| {
        for _ in 1..seats.len() {
            let (left, roster) = (left.clone(), &roster);
            s.spawn(move || {
                let sealed = roster.all_bound().unwrap();
                roster.all_left(sealed);
                left.send(()).unwrap();
            });
        }
        let sealed = roster.all_bound().unwrap();
        let early = news.recv_timeout(TOO_EARLY);
        roster.all_left(sealed);
        early
    });
    assert_eq!(early, Err(RecvTimeoutError::Timeout), "left while one ran");
    assert_eq!(news.try_iter().count(), CPUS as usize - 1);
}

#[test]
fn one_failed_bind_stops_all() {
    let (roster, seats) = Roster::new(CpuCount::new(CPUS).unwrap());
    let why = |text: &str| CpuError(io::Error::other(text.to_owned()));
    let (bad, good) = seats.split_first().unwrap();
    let (back, news) = channel();
    for _ in good {
        let (back, roster) = (back.clone(), roster.clone());
        thread::spawn(move || back.send(roster.all_bound().map(drop)));
    }
    // All of them wait by then.
    let early = news.recv_timeout(TOO_EARLY);
    assert_eq!(early, Err(RecvTimeoutError::Timeout), "ran without CPU 0");
    roster.abort(bad.id(), why("no room"));
    for _ in good {
        let heard = news.recv_timeout(Duration::from_secs(20));
        assert_eq!(heard.expect("nobody told it"), Err(StartAborted));
    }
    // One that comes late learns it too, and the first reason stays.
    assert_eq!(roster.all_bound().map(drop), Err(StartAborted));
    roster.abort(CpuId(2), why("no room either"));
    let (id, CpuError(first)) = roster.failure().expect("a reason");
    assert_eq!((id, first.to_string().as_str()), (CpuId(0), "no room"));
}

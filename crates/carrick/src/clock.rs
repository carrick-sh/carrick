//! The machine's wall clock goes by the host's, or by the one that an embedder has given it.
use crate::{
    jobs::{Board, ClockIsHere},
    link::Link,
    threads::{self, Alarm},
};
use carrick_wire::{Setting, WallTime, wrong};
use std::{
    io,
    sync::{
        Arc,
        mpsc::{RecvTimeoutError, Sender, channel},
    },
    thread::JoinHandle,
    time::{Duration, SystemTime},
};

/// What the wall clock says now.
pub(crate) type Wall = Box<dyn Fn() -> SystemTime + Send>;

/// So often somebody looks whether the machine's clock is still right. A host has no common way to say that its clock was set or that it
/// has slept, and two clocks never go equally fast for long.
const EVERY: Duration = Duration::from_secs(1);
pub(crate) const NAME: &str = "carrick clock";

/// The thread that does that. It ends with this, and as soon as the machine's last CPU has left.
pub(crate) struct Clock {
    /// Nothing is ever sent. `None` once it has been told to end.
    ends: Option<Sender<()>>,
    thread: JoinHandle<()>,
}
#[cfg(test)]
thread_local! {
    static REFUSE_START: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
#[cfg(test)]
pub(crate) fn refuse_next_start() {
    REFUSE_START.with(|flag| flag.set(true));
}

impl Clock {
    pub fn start(
        link: Arc<Link>,
        board: Arc<Board>,
        initial: WallTime,
        wall: Wall,
        alarm: &Alarm,
    ) -> io::Result<Clock> {
        #[cfg(test)]
        if REFUSE_START.with(|flag| flag.replace(false)) {
            return Err(io::Error::other("refused by test"));
        }
        let (ends, ended) = channel::<()>();
        let mut last = Setting::always(initial);
        // It goes last, so whoever hears that the thread has gone finds nothing of it any more.
        let its = (link, wall, ClockIsHere::new(board));
        let life = move |(link, wall, here): &mut (Arc<Link>, Wall, ClockIsHere)| {
            while ended.recv_timeout(EVERY) == Err(RecvTimeoutError::Timeout)
                && (link.sets_the_clock(wall, &mut last, here.board())
                    || wrong!(TheClocksThreadStays))
            {}
        };
        let thread = threads::spawn(NAME.into(), alarm, its, life, drop)?;
        Ok(Clock {
            ends: Some(ends),
            thread,
        })
    }
    /// Tells it to end, and waits for nobody: it may be in the embedder's own code. [`Board::clock_has_gone`] says when it has.
    pub fn ends(&mut self) {
        self.ends = None
    }
    /// For whoever has heard that it has gone.
    pub fn thread(self) -> JoinHandle<()> {
        self.thread
    }
}

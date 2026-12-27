//! The machine's wall clock goes by the host's, or by the one that an embedder has given it.
use crate::{
    jobs::Board,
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
    thread::{self, JoinHandle},
    time::{Duration, SystemTime},
};

/// What the wall clock says now.
pub(crate) type Wall = Box<dyn Fn() -> SystemTime + Send>;

/// So often somebody looks whether the machine's clock is still right. A host has no common way to say that its clock was set or that it
/// has slept, and two clocks never go equally fast for long.
const EVERY: Duration = Duration::from_secs(1);

/// The thread that does that. It ends with this, and as soon as the machine's last CPU has left.
pub(crate) struct Clock {
    /// Nothing is ever sent.
    ends: Sender<()>,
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
        let life = move |(link, board, wall): &mut (Arc<Link>, Arc<Board>, Wall)| {
            while ended.recv_timeout(EVERY) == Err(RecvTimeoutError::Timeout)
                && (link.sets_the_clock(wall, &mut last, board) || wrong!(TheClocksThreadStays))
            {
            }
        };
        let thread = threads::spawn(
            "carrick clock".into(),
            alarm,
            (link, board, wall),
            life,
            drop,
        )?;
        Ok(Clock { ends, thread })
    }
    /// Returns once it has ended.
    pub fn end(self) {
        let Clock { ends, thread } = self;
        #[cfg(carrick_planted)]
        if wrong!(TheClocksThreadStays) {
            #[expect(clippy::mem_forget, reason = "that's the mistake")]
            return std::mem::forget((ends, thread));
        }
        drop(ends);
        // As for a CPU's thread: the machine's error has its words.
        let good = thread.join().is_ok() || thread::panicking();
        debug_assert!(good, "the clock's thread panicked on its way out");
    }
}

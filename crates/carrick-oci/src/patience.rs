//! How long we wait for a registry: one clock, right above the socket. TLS and HTTP come on top of it, so whatever they
//! read has the same deadlines: one for silence (paused while the watcher runs) and one for the whole pull.
use crate::Limits;
use carrick_wire::wrong;
use std::{
    io::{self, ErrorKind, Read},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};
use ureq::{
    Error, Timeout,
    unversioned::transport::{Buffers, ConnectionDetails, Connector, NextTimeout, Transport, time},
};

/// One for each pull. The connection has it, and whoever reads from that.
#[derive(Clone, Debug)]
pub(crate) struct Patience(Arc<Mutex<Clock>>);

#[derive(Debug)]
struct Clock {
    silence: Duration,
    /// Active deadline for the current silence window. `None` is a time that no clock reaches.
    silence_until: Option<Instant>,
    /// Remaining `silence` time saved while the watcher runs between `WouldBlock` and the next read.
    paused: Option<Duration>,
    /// Deadline for the whole pull, fixed when the pull starts. `None` is a time that no clock reaches.
    pull_until: Option<Instant>,
    heard: Heard,
}

/// Does somebody want to know when anything comes?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Heard {
    /// Nobody asks for that.
    Unasked,
    NothingYet,
    /// Something has come, and that is all that we know here.
    Something,
}

/// Margin so `ureq`'s unchecked `Instant + Duration` cannot overflow right after our check.
const OVERFLOW_MARGIN: Duration = Duration::from_secs(60);

/// `None` if adding `limit` to `Instant::now()` would overflow (such as [`Duration::MAX`]), which switches the limit off.
pub(crate) fn finite(limit: Duration) -> Option<Duration> {
    Instant::now()
        .checked_add(limit.saturating_add(OVERFLOW_MARGIN))
        .map(|_| limit)
}

impl Patience {
    pub(crate) fn new(limits: Limits) -> Patience {
        let now = Instant::now();
        let clock = Clock {
            silence: limits.silence,
            silence_until: finite(limits.silence).and_then(|d| now.checked_add(d)),
            paused: None,
            pull_until: finite(limits.pull).and_then(|d| now.checked_add(d)),
            heard: Heard::Unasked,
        };
        Patience(Arc::new(Mutex::new(clock)))
    }
    fn clock(&self) -> MutexGuard<'_, Clock> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// From now on the registry has all of its `silence` time again.
    pub(crate) fn begins(&self) {
        let mut clock = self.clock();
        clock.silence_until = finite(clock.silence).and_then(|d| Instant::now().checked_add(d));
        clock.paused = None;
        clock.heard = Heard::Unasked;
    }
    /// Saves what remains of `silence` while the watcher runs, so the watcher's own time doesn't count against the server.
    fn pauses(&self) {
        if wrong!(WatcherCountsAsSilence) {
            return;
        }
        let mut clock = self.clock();
        let now = Instant::now();
        clock.paused = clock
            .silence_until
            .map(|until| until.saturating_duration_since(now));
    }
    /// Restores the `silence` deadline after the watcher returns.
    fn resumes(&self) {
        let mut clock = self.clock();
        if let Some(left) = clock.paused.take() {
            clock.silence_until = Instant::now().checked_add(left);
        }
    }
    /// What remains of the whole pull's time, or `Err(Timeout::Global)` once it is over.
    pub(crate) fn pull_left(&self) -> Result<Option<Duration>, Error> {
        if wrong!(APullHasNoDeadline) {
            return Ok(None);
        }
        let Some(until) = self.clock().pull_until else {
            return Ok(None);
        };
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Error::Timeout(Timeout::Global));
        }
        Ok(Some(left))
    }
    /// Whether the whole pull's time is already over.
    pub(crate) fn is_pull_over(&self) -> bool {
        if wrong!(APullHasNoDeadline) {
            return false;
        }
        let Some(until) = self.clock().pull_until else {
            return false;
        };
        until.saturating_duration_since(Instant::now()).is_zero()
    }
    /// What is left of both clocks, for somebody who may have a limit of their own.
    fn left(&self, mut theirs: NextTimeout) -> Result<NextTimeout, Error> {
        let now = Instant::now();
        let (silence_until, pull_until) = {
            let clock = self.clock();
            (clock.silence_until, clock.pull_until)
        };
        if !wrong!(APullHasNoDeadline)
            && let Some(until) = pull_until
        {
            let left = until.saturating_duration_since(now);
            if left.is_zero() {
                return Err(Error::Timeout(Timeout::Global));
            }
            let after = time::Duration::Exact(left);
            if after < theirs.after {
                theirs = NextTimeout {
                    after,
                    reason: Timeout::Global,
                    ..theirs
                };
            }
        }
        if !wrong!(DripsForEver)
            && let Some(until) = silence_until
        {
            let left = until.saturating_duration_since(now);
            if left.is_zero() {
                return Err(Error::Timeout(Timeout::PerRead));
            }
            let after = time::Duration::Exact(left);
            if after < theirs.after {
                theirs = NextTimeout {
                    after,
                    reason: Timeout::PerRead,
                    ..theirs
                };
            }
        }
        Ok(theirs)
    }
}

/// A layer, piece by piece. The registry has all of its `silence` time for each piece, while the pull's own deadline
/// still runs across all of them.
///
/// A read ends with [`ErrorKind::WouldBlock`] if something has come and no piece is whole yet. The next one goes on from
/// there, with the `silence` clock paused in between so the watcher's own time does not count against the registry.
pub(crate) struct Pieces<R> {
    from: R,
    patience: Patience,
    /// The last read had no piece, and this one goes on with it.
    goes_on: bool,
}

impl<R: Read> Pieces<R> {
    pub(crate) fn new(from: R, patience: Patience) -> Pieces<R> {
        Pieces {
            from,
            patience,
            goes_on: false,
        }
    }
}

impl<R: Read> Read for Pieces<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.patience.pull_left().map_err(Error::into_io)?;
        if !self.goes_on || wrong!(ABodyHasNoDeadline) {
            self.patience.begins();
        } else {
            self.patience.resumes();
        }
        self.patience.clock().heard = if wrong!(NobodyLooksUp) {
            Heard::Unasked
        } else {
            Heard::NothingYet
        };
        let got = self.from.read(buf);
        self.goes_on = matches!(&got, Err(why) if why.kind() == ErrorKind::WouldBlock);
        if self.goes_on {
            self.patience.pauses();
        }
        got
    }
}

impl<In: Transport> Connector<In> for Patience {
    type Out = Patient<In>;
    fn connect(
        &self,
        _: &ConnectionDetails<'_>,
        socket: Option<In>,
    ) -> Result<Option<Patient<In>>, Error> {
        Ok(socket.map(|socket| Patient {
            socket,
            patience: self.clone(),
        }))
    }
}

/// A connection that knows how long it may take.
#[derive(Debug)]
pub(crate) struct Patient<T> {
    socket: T,
    patience: Patience,
}

impl<T: Transport> Transport for Patient<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.socket.buffers()
    }
    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), Error> {
        let left = self.patience.left(timeout)?;
        self.socket.transmit_output(amount, left)
    }
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        let left = self.patience.left(timeout)?;
        if self.patience.clock().heard == Heard::Something {
            return Err(Error::Io(ErrorKind::WouldBlock.into()));
        }
        let came = self.socket.await_input(left)?;
        let mut clock = self.patience.clock();
        if clock.heard == Heard::NothingYet {
            clock.heard = Heard::Something;
        }
        Ok(came)
    }
    fn is_open(&mut self) -> bool {
        self.socket.is_open()
    }
    fn is_tls(&self) -> bool {
        self.socket.is_tls()
    }
}

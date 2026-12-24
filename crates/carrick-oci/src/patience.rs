//! How long we wait for a registry: one clock, right above the socket. TLS and HTTP come on top of it, so whatever they
//! read has the same deadline.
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
    limit: Duration,
    /// `None` is a time that no clock reaches.
    until: Option<Instant>,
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

impl Patience {
    pub(crate) fn new(limit: Duration) -> Patience {
        let clock = Clock {
            limit,
            until: Instant::now().checked_add(limit),
            heard: Heard::Unasked,
        };
        Patience(Arc::new(Mutex::new(clock)))
    }
    fn clock(&self) -> MutexGuard<'_, Clock> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// From now on the registry has all of its time again.
    pub(crate) fn begins(&self) {
        let mut clock = self.clock();
        clock.until = Instant::now().checked_add(clock.limit);
        clock.heard = Heard::Unasked;
    }
    /// What is left of it, for somebody who may have a limit of their own.
    fn left(&self, theirs: NextTimeout) -> Result<NextTimeout, Error> {
        let Some(until) = self.clock().until else {
            return Ok(theirs);
        };
        let left = until.saturating_duration_since(Instant::now());
        if wrong!(DripsForEver) {
            return Ok(theirs);
        }
        if left.is_zero() {
            return Err(Error::Timeout(Timeout::PerRead));
        }
        let (after, reason) = (time::Duration::Exact(left), Timeout::PerRead);
        if after < theirs.after {
            return Ok(NextTimeout {
                after,
                reason,
                ..theirs
            });
        }
        Ok(theirs)
    }
}

/// A layer, piece by piece. The registry has all of its time for each piece.
///
/// A read ends with [`ErrorKind::WouldBlock`] if something has come and no piece is whole yet. The next one goes on from
/// there, and the time does too. So whoever reads can look up in between.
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
        if !self.goes_on || wrong!(ABodyHasNoDeadline) {
            self.patience.begins();
        }
        self.patience.clock().heard = if wrong!(NobodyLooksUp) {
            Heard::Unasked
        } else {
            Heard::NothingYet
        };
        let got = self.from.read(buf);
        self.goes_on = matches!(&got, Err(why) if why.kind() == ErrorKind::WouldBlock);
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

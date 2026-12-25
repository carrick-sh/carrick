//! What a program reads, and who brings it.
use crate::{
    link::{ReplyTo, Room},
    lock,
    reactor::{Feed, Reactor},
    tap::{Loan, Tap},
};
use carrick_wire::Reply;
use std::sync::{Arc, Mutex};

/// Where the bytes of one input come from.
pub(crate) enum Source {
    /// They are here already.
    Bytes(Mutex<Rest>),
    /// The embedder writes them into a pipe, whenever it likes.
    Pipe(Arc<Reactor>, Arc<Feed>),
    /// They come from wherever this process has its own.
    Lent(Arc<Tap>, Arc<Loan>),
}
/// What the program hasn't got yet.
pub(crate) struct Rest {
    all: Vec<u8>,
    /// So many it has.
    gone: usize,
}
impl Source {
    pub fn bytes(all: Vec<u8>) -> Source {
        Source::Bytes(Mutex::new(Rest { all, gone: 0 }))
    }
    /// For people who ask what a program waits for.
    pub fn is_from(&self) -> &'static str {
        match self {
            Source::Bytes(_) => "from memory",
            Source::Pipe(..) => "from a pipe",
            Source::Lent(..) => "from a file of this process",
        }
    }
    /// The kernel has one of these out at a time.
    pub fn recv(&self, room: Room) {
        match self {
            Source::Bytes(rest) => {
                let mut rest = lock(rest);
                let some = rest.all.get(rest.gone..).unwrap_or_default();
                let count = room.fill(some);
                rest.gone = rest.gone.saturating_add(count)
            }
            Source::Pipe(reactor, from) => reactor.recv(from.clone(), room),
            Source::Lent(tap, of) => tap.recv(of.clone(), room),
        }
    }
    /// The program is over. What somebody has given it is its own, but from what it was lent nobody takes anything any more. Gives
    /// back what still waits for that.
    pub fn takes_back(&self) -> Vec<Room> {
        match self {
            Source::Bytes(_) | Source::Pipe(..) => Vec::new(),
            Source::Lent(tap, of) => tap.takes_back(of),
        }
    }
    /// All that the kernel has asked for has gone to [`recv`](Source::recv) before. Whoever has the other end of a pipe finds that
    /// it's closed by the time the kernel hears that.
    pub fn close(self: Arc<Source>, reply: ReplyTo) {
        match &*self {
            Source::Bytes(_) => reply.send(Reply {
                count: 0,
                error: None,
            }),
            Source::Pipe(reactor, from) => {
                let (reactor, from) = (reactor.clone(), from.clone());
                // Or the pipe would stay open for a moment longer than the kernel knows of.
                drop(self);
                reactor.hang_up(from, reply)
            }
            Source::Lent(tap, of) => tap.hang_up(of, reply),
        }
    }
}

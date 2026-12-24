//! What a program reads, and who brings it.
use crate::{
    link::{ReplyTo, Room},
    lock,
};
use carrick_wire::Reply;
use std::sync::Mutex;

/// Where the bytes of one input come from.
pub(crate) enum Source {
    /// They are here already.
    Bytes(Mutex<Rest>),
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
    /// The kernel has one of these out at a time.
    pub fn recv(&self, room: Room) {
        match self {
            Source::Bytes(rest) => {
                let mut rest = lock(rest);
                let some = rest.all.get(rest.gone..).unwrap_or_default();
                let count = room.fill(some);
                rest.gone = rest.gone.saturating_add(count)
            }
        }
    }
    /// All that the kernel has asked for has gone to [`recv`](Source::recv) before.
    pub fn close(&self, reply: ReplyTo) {
        match self {
            Source::Bytes(_) => reply.send(Reply {
                count: 0,
                error: None,
            }),
        }
    }
}

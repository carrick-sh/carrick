//! What a descriptor shows to whoever waits for it: `poll`, `select` and `epoll`. SLICE5.md, 5.6, writes it.
#![expect(dead_code, reason = "5.6 is the first that uses it")]
#![expect(
    clippy::todo,
    reason = "5.6 says when a wait is over, after a page of its own"
)]
use carrick_linux_abi::PollEvents;
use carrick_sync::State;

/// What is true of one descriptor now. Whoever changes the thing changes this in the same turn, so nobody sees half a change.
///
/// Its gate is an `ObjectL`, as the thing's own is. At another rank it would stay under the kernel's lock.
pub(crate) struct Marks {
    now: PollEvents,
    news: News,
}
/// How often bytes, or room, have come. It only grows, and says to `EPOLLET` whether there is something new.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct News {
    /// Bare: a count that is only compared.
    to_read: u64,
    /// Bare: the same.
    to_write: u64,
}
/// Until when somebody waits.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Sees {
    /// Until one of these is true. ERR and HUP always count: poll(2).
    Any(PollEvents),
    /// Until something has come for one of these since then.
    Newer(PollEvents, News),
    /// Until none of these is true any more.
    Gone(PollEvents),
}
/// What was true at the end of the wait.
pub(crate) struct Found {
    pub(crate) events: PollEvents,
    pub(crate) news: News,
}
impl State for Marks {
    type Shared = ();
    type Want = Sees;
    type Got = Found;
    const NAME: &'static str = "what a descriptor shows";
    fn ready(&self, _: &(), _: &Sees) -> bool {
        todo!("5.6")
    }
    fn take(&mut self, _: &(), _: &Sees) -> Found {
        todo!("5.6")
    }
}

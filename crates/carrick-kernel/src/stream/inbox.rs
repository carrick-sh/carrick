//! What an input knows: which bytes have come, which of them are read, what may be asked for, and how it ended.
//!
//! There is no lock in here, no memory and no request. So a test can try it in an ordinary process, and a socket can take it as it
//! is. The bytes themselves lie in a ring that somebody else has.
use carrick_wire::{HostError, Reply, check, low_half, must, wrong};

/// A byte of a stream, by how many came before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position(u64);
impl Position {
    /// Bare: the number itself, for a request, and for the place in a ring.
    pub const fn get(self) -> u64 {
        self.0
    }
    /// So many bytes later.
    ///
    /// Bare: a count of bytes.
    fn after(self, bytes: u32) -> Position {
        Position(must(
            self.0.checked_add(bytes.into()),
            "2^64 bytes of a stream",
        ))
    }
}

pub struct Inbox {
    /// How many bytes its ring holds.
    ///
    /// Bare: a count of bytes.
    size: u32,
    /// The first byte that hasn't come.
    came: Position,
    /// The first one that nobody has read.
    read: Position,
    /// What somebody has wanted, and nobody has asked the host for since.
    wanted: Wanted,
    /// So many bytes may come with the next answer. 0 if there is nothing out.
    ///
    /// Bare: a count of bytes.
    asked: u32,
    end: Option<End>,
}
/// Whoever wants the most counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Wanted {
    Nothing,
    /// Any bytes. There were none.
    Some,
    /// More than there are, however many that is.
    More,
}
/// There will be no more bytes. The first of these stays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Over,
    Broken(HostError),
}
/// What to ask the host for: from this byte on, as many as there is room for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fetch {
    pub first: Position,
    /// Bare: a count of bytes.
    pub room: u32,
}
/// What a reader finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    Bytes {
        first: Position,
        /// Bare: a count of bytes.
        count: u32,
    },
    /// Not yet.
    Nothing,
    /// All of it has been read.
    Over,
    /// The host can't say what comes next. All that had come before has been read.
    Broken(HostError),
}
impl Inbox {
    /// For a ring of so many bytes.
    ///
    /// Bare: a count of bytes.
    pub fn new(size: u32) -> Inbox {
        check(size > 0, "a ring without room");
        Inbox {
            size,
            came: Position(0),
            read: Position(0),
            wanted: Wanted::Nothing,
            asked: 0,
            end: None,
        }
    }
    /// How many have come and nobody has read them.
    ///
    /// Bare: a count of bytes.
    fn queued(&self) -> u32 {
        let queued = must(
            self.came.0.checked_sub(self.read.0),
            "more was read than came",
        );
        check(
            queued <= self.size.into(),
            "an input has more than its ring holds",
        );
        low_half(queued)
    }
    /// Somebody wants bytes, and there are none. Nobody asks the host before that. If something is out already, whoever wants
    /// some gets those. True if that is new, so that somebody may have to ask now.
    pub fn want(&mut self) -> bool {
        self.wants(Wanted::Some)
    }
    /// Somebody counts what is there, and may do so until there is enough. So they want more also if there is something. Whoever only
    /// waits for any bytes says [`want`](Inbox::want).
    pub fn want_more(&mut self) -> bool {
        self.wants(Wanted::More)
    }
    fn wants(&mut self, what: Wanted) -> bool {
        let before = self.wanted;
        if self.asked == 0 || wrong!(WantsMoreThanItsAnswer) {
            self.wanted = before.max(what)
        }
        self.wanted != before || wrong!(EveryWishIsNew)
    }
    /// What to ask for now, if anything. Whoever acts on it has the stream's slot in its hand: that is the proof that nothing is
    /// out.
    ///
    /// Nobody asks while more than half of the ring is full. Otherwise a program that reads a byte at a time could make the host
    /// send as few each time. Whoever counts may never read before there is more than that, so for them a sixteenth is room enough.
    pub fn may_ask(&self) -> Option<Fetch> {
        let room = self.size - self.queued();
        let counts = self.wanted == Wanted::More && !wrong!(TheCountEndsAtHalf);
        let least = if wrong!(AsksForAByteOfRoom) {
            1
        } else if counts {
            self.size.div_ceil(16)
        } else {
            self.size.div_ceil(2)
        };
        let wanted = self.wanted > Wanted::Nothing || wrong!(AsksBeforeAnybodyReads);
        (wanted && self.end.is_none() && room >= least).then_some(Fetch {
            first: self.came,
            room,
        })
    }
    /// The same, and it has been done.
    pub fn ask(&mut self) -> Option<Fetch> {
        let ask = self.may_ask()?;
        self.wanted = Wanted::Nothing;
        self.asked = ask.room;
        Some(ask)
    }
    /// The host's answer. It may bring bytes and say why there will be no more. Without either it's the end.
    pub fn hear(&mut self, reply: Reply) {
        check(
            reply.count <= self.asked.into(),
            "SLOT: more bytes came than there was room for",
        );
        self.asked = 0;
        self.came = self.came.after(low_half(reply.count));
        match reply.error {
            Some(why) => self.breaks(why),
            None if reply.count == 0 => {
                self.end.get_or_insert(End::Over);
            }
            None => {}
        }
    }
    /// Nothing will ever come, or nothing more.
    pub fn breaks(&mut self, why: HostError) {
        let end = if wrong!(AnErrorLooksLikeTheEnd) {
            End::Over
        } else {
            End::Broken(why)
        };
        self.end.get_or_insert(end);
    }
    /// Bytes come before the end, and before an error. Those are there for ever.
    pub fn found(&self) -> Found {
        let count = self.queued();
        match self.end {
            _ if count > 0 && !(self.end.is_some() && wrong!(TheEndBeforeTheBytes)) => {
                Found::Bytes {
                    first: self.read,
                    count,
                }
            }
            None => Found::Nothing,
            Some(End::Over) => Found::Over,
            Some(End::Broken(why)) => Found::Broken(why),
        }
    }
    /// So many have been copied out.
    ///
    /// Bare: a count of bytes.
    pub fn took(&mut self, bytes: u32) {
        check(bytes <= self.queued(), "more was read than there is");
        self.read = self.read.after(bytes)
    }
    #[cfg(carrick_planted)]
    pub(super) fn forgets_its_end(&mut self) {
        self.end = None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Always the same numbers from the same seed.
    struct Chance(u64);
    impl Chance {
        fn below(&mut self, n: u32) -> u32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 32) as u32 % n
        }
    }
    const CLOSED: HostError = HostError::Closed;
    fn bytes(count: u32) -> Reply {
        Reply {
            count: count.into(),
            error: None,
        }
    }
    const NO_MORE: Reply = Reply {
        count: 0,
        error: None,
    };
    /// An input whose ring holds 8 bytes, and somebody wants some.
    fn wanted() -> Inbox {
        let mut inbox = Inbox::new(8);
        inbox.want();
        inbox
    }

    /// Reads and answers of any length, against a ring and a queue. The bytes are numbered, so each has to come once and in its
    /// order, whatever the host and the reader do.
    #[test]
    fn every_byte_once_and_in_order() {
        for (seed, size) in (1..=200).zip([1, 2, 3, 7, 8, 64, 100].into_iter().cycle()) {
            let mut chance = Chance(seed);
            let mut inbox = Inbox::new(size);
            let mut ring = vec![0u8; size as usize];
            let mut queue = VecDeque::new();
            let (mut sent, mut read, mut out) = (0u8, 0u8, None::<Fetch>);
            let place =
                |at: Position, n: u32| ((at.get() + u64::from(n)) % u64::from(size)) as usize;
            for _ in 0..2000 {
                if let Some(ask) = out.take_if(|_| chance.below(2) == 0) {
                    let count = 1 + chance.below(ask.room);
                    for n in 0..count {
                        ring[place(ask.first, n)] = sent;
                        queue.push_back(sent);
                        sent = sent.wrapping_add(1);
                    }
                    inbox.hear(bytes(count))
                }
                match inbox.found() {
                    Found::Bytes { first, count } => {
                        assert_eq!(
                            count as usize,
                            queue.len(),
                            "seed {seed}: how many there are"
                        );
                        let some = chance.below(count + 1);
                        for n in 0..some {
                            assert_eq!(ring[place(first, n)], read, "seed {seed}: another byte");
                            assert_eq!(queue.pop_front(), Some(read));
                            read = read.wrapping_add(1);
                        }
                        inbox.took(some)
                    }
                    Found::Nothing => _ = inbox.want(),
                    end @ (Found::Over | Found::Broken(_)) => {
                        panic!("seed {seed}: nobody has ended it: {end:?}")
                    }
                }
                if out.is_none() {
                    out = inbox.ask()
                }
            }
        }
    }
    #[test]
    fn nobody_asks_before_somebody_wants() {
        let mut inbox = Inbox::new(8);
        assert_eq!(inbox.ask(), None, "nobody has wanted anything");
        inbox.want();
        let first = Position(0);
        assert_eq!(inbox.ask(), Some(Fetch { first, room: 8 }));
        assert_eq!(inbox.ask(), None, "it has asked already");
        inbox.want();
        inbox.hear(bytes(3));
        assert_eq!(inbox.ask(), None, "nobody has read those");
    }
    /// A `poll` may have one input in its list very many times. Only the first of them makes the gate look for somebody who asks.
    #[test]
    fn a_wish_is_new_only_once() {
        let mut inbox = Inbox::new(8);
        assert!(inbox.want(), "the first one");
        assert!(!inbox.want(), "one after the other");
        assert!(inbox.want_more(), "more than that");
        assert!(!inbox.want(), "one after more than that");
        assert!(inbox.ask().is_some());
        assert!(!inbox.want(), "it's asked already")
    }
    /// With a socket somebody may want more before all has been read.
    #[test]
    fn half_the_ring_is_free_or_nobody_asks() {
        let mut inbox = wanted();
        assert!(inbox.ask().is_some());
        inbox.hear(bytes(8));
        inbox.want();
        inbox.took(3);
        assert_eq!(inbox.ask(), None, "there is room for 3 of 8");
        inbox.took(1);
        let first = Position(8);
        assert_eq!(inbox.ask(), Some(Fetch { first, room: 4 }));
    }
    /// Whoever counts never reads before there is enough, so there is always more until the ring is nearly full. That is so whoever else
    /// wants something meanwhile.
    #[test]
    fn whoever_counts_gets_more() {
        for (others_before, others_after) in [(false, false), (true, false), (false, true)] {
            let mut inbox = Inbox::new(32);
            for (there, room) in [(0, 32), (3, 29), (16, 16), (17, 15), (30, 2)] {
                inbox.hear_up_to(there);
                if others_before {
                    inbox.want();
                }
                inbox.want_more();
                if others_after {
                    inbox.want();
                }
                let first = Position(there.into());
                assert_eq!(
                    inbox.ask(),
                    Some(Fetch { first, room }),
                    "{there} are there"
                );
                inbox.want_more();
                assert_eq!(inbox.ask(), None, "it has asked already")
            }
            inbox.hear_up_to(31);
            inbox.want_more();
            assert_eq!(inbox.ask(), None, "less than a sixteenth is free");
            inbox.took(1);
            assert!(inbox.ask().is_some(), "and now there is room")
        }
    }
    impl Inbox {
        /// An answer, after which so many have come. None if there are as many already.
        fn hear_up_to(&mut self, there: u32) {
            let more = there - low_half(self.came.0);
            if more > 0 {
                self.hear(bytes(more))
            }
        }
    }
    #[test]
    fn the_bytes_come_before_the_end() {
        for (last, end) in [
            (NO_MORE, Found::Over),
            (
                Reply {
                    count: 0,
                    error: Some(CLOSED),
                },
                Found::Broken(CLOSED),
            ),
            (
                Reply {
                    count: 2,
                    error: Some(CLOSED),
                },
                Found::Broken(CLOSED),
            ),
        ] {
            let mut inbox = wanted();
            assert!(inbox.ask().is_some());
            inbox.hear(bytes(2));
            inbox.want();
            assert!(inbox.ask().is_some());
            inbox.hear(last);
            let count = 2 + last.count as u32;
            let first = Position(0);
            assert_eq!(inbox.found(), Found::Bytes { first, count }, "{last:?}");
            inbox.took(count);
            for _ in 0..2 {
                assert_eq!(inbox.found(), end, "the end after {last:?}")
            }
            inbox.want();
            assert_eq!(inbox.ask(), None, "nobody asks behind the end");
        }
    }
    #[test]
    fn an_error_never_looks_like_the_end() {
        let mut inbox = Inbox::new(8);
        inbox.breaks(HostError::Denied);
        assert_eq!(inbox.found(), Found::Broken(HostError::Denied));
        inbox.breaks(CLOSED);
        assert_eq!(
            inbox.found(),
            Found::Broken(HostError::Denied),
            "the first one stays"
        );
    }
    #[test]
    #[should_panic(expected = "SLOT: more bytes came than there was room for")]
    fn a_host_that_sends_too_much() {
        let mut inbox = wanted();
        assert!(inbox.ask().is_some());
        inbox.hear(bytes(9))
    }
    #[test]
    #[should_panic(expected = "SLOT: more bytes came than there was room for")]
    fn an_answer_that_nobody_asked_for() {
        Inbox::new(8).hear(bytes(1))
    }
}

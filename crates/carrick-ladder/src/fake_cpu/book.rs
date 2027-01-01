//! What the [`Host`](super::Host) remembers, as `carrick`'s own does: which jobs run, what they were offered, and
//! which streams are open. So every test looks whether the kernel keeps its side of `carrick-wire`'s protocol.
//!
//! And it looks after some rules of the kernel's own, which `carrick` doesn't ask for: a stream has one `Send` out
//! at a time, no `Close` beside it, and no other one after an error. It has one `Recv` out at a time, and no other one
//! after the end.
use carrick_wire::{Command, JobId, News, Offer, Reply, Request, StreamId, Verb};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Book {
    /// How far each has come, until it is over.
    jobs: BTreeMap<u32, Job>,
    /// Whose they are, until the kernel opens them or their job is over.
    offers: BTreeMap<u32, Offered>,
    /// From the kernel's `Open` until the host has answered its `Close`.
    streams: BTreeMap<u32, Stream>,
    /// The kernel's question for a command is out.
    asking: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Job {
    Launched,
    Loaded,
}
#[derive(Clone, Copy)]
struct Offered {
    job: JobId,
    /// The program reads it.
    is_input: bool,
}
struct Stream {
    of: Offered,
    state: End,
    /// The host has bytes of it, and hasn't said yet how many it takes.
    sending: bool,
    /// The host is to bring bytes, and hasn't yet.
    receiving: bool,
    /// The host has said that there will be no more bytes.
    has_ended: bool,
    /// How many requests about it have come.
    asked: u32,
    /// How many came before its `Close`, as that says.
    after: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// Its `Open` isn't answered.
    Asked,
    Open,
    /// The host takes no more.
    Closed,
    /// Its `Close` isn't answered.
    Closing,
}

impl Book {
    pub(super) fn tells(&mut self, command: &Command) {
        if command.verb != Verb::Launch as u32 {
            return;
        }
        let job = command.job;
        let again = self.jobs.insert(job.0, Job::Launched).is_some();
        assert!(!again, "job {} runs already", job.0);
        for (n, offer) in command.stdio.into_iter().enumerate() {
            let is_input = n == 0;
            if offer != Offer::NONE {
                self.offers.insert(offer.0, Offered { job, is_input });
            }
        }
    }
    /// The kernel has just asked for this. Whatever is wrong with it is the kernel's mistake.
    pub(super) fn hears(&mut self, request: &Request) {
        match *request {
            Request::Open { stream, offer } => {
                let of = self.offers.remove(&offer.0);
                let new = Stream {
                    of: of.unwrap_or_else(|| panic!("it opens {offer:?}, which nobody offers")),
                    state: End::Asked,
                    sending: false,
                    receiving: false,
                    has_ended: false,
                    asked: 1,
                    after: 0,
                };
                let again = self.streams.insert(stream.0, new).is_some();
                assert!(!again, "{stream:?} is open already")
            }
            Request::Send { stream, .. } => {
                let its = self.stream(stream);
                assert!(
                    its.state == End::Open,
                    "the host takes no more, and gets more"
                );
                assert!(!its.sending, "it sends twice at once for {stream:?}");
                its.sending = true;
                its.asked += 1
            }
            Request::Recv { stream, .. } => {
                let its = if self.is_early(stream) {
                    self.streams.get_mut(&stream.0).expect("it's there")
                } else {
                    self.stream(stream)
                };
                assert!(
                    !its.receiving,
                    "it asks twice at once for {stream:?}'s bytes"
                );
                assert!(!its.has_ended, "it asks for what comes behind the end");
                its.receiving = true;
                its.asked += 1
            }
            Request::Close { stream, after } => {
                let its = self.stream(stream);
                let come = its.asked;
                // One `Recv` may still lie in another CPU's outbox.
                let is_right = after == come || its.of.is_input && after == come + 1;
                assert!(
                    is_right,
                    "{come} requests about it have come before its `Close`, which says {after}"
                );
                its.after = after;
                assert!(
                    !its.sending,
                    "it closes {stream:?} while the host takes its bytes"
                );
                its.state = End::Closing
            }
            Request::Report { job, news } => self.hears_news(job, news),
            Request::NextCommand { .. } => {
                assert!(!self.asking, "it asks for two commands at once");
                self.asking = true
            }
        }
    }
    /// It's to close once a `Recv` has come that is still in another CPU's outbox.
    pub(super) fn is_early(&self, id: StreamId) -> bool {
        let its = self.streams.get(&id.0);
        its.is_some_and(|its| its.asked < its.after)
    }
    /// The kernel doesn't use it any more, and hasn't heard that it's closed.
    pub(super) fn is_closing(&self, id: StreamId) -> bool {
        let its = self.streams.get(&id.0);
        its.is_some_and(|its| its.state == End::Closing)
    }
    /// The host has answered its `Open`, and the kernel hasn't asked for its `Close`.
    fn stream(&mut self, id: StreamId) -> &mut Stream {
        let its = self.streams.get_mut(&id.0);
        its.filter(|its| !matches!(its.state, End::Asked | End::Closing))
            .expect("the host knows no such stream")
    }
    fn hears_news(&mut self, id: JobId, news: News) {
        let job = self.jobs.get_mut(&id.0);
        let job = job.unwrap_or_else(|| panic!("nobody has started job {}", id.0));
        let wanted = match news {
            News::Loaded | News::NotStarted(_) => Job::Launched,
            News::Ended(_) => Job::Loaded,
        };
        assert_eq!(*job, wanted, "{news:?} of job {}", id.0);
        if news == News::Loaded {
            *job = Job::Loaded;
            return;
        }
        let mut its = self.streams.values().filter(|its| its.of.job == id);
        assert!(
            its.all(|its| its.state != End::Asked),
            "job {} is over, and an `Open` of it isn't answered",
            id.0
        );
        // The real host forgets them now. If the kernel opened one after this, nobody would know it.
        self.offers.retain(|_, of| of.job != id);
        self.jobs.remove(&id.0);
    }
    pub(super) fn answers(&mut self, request: &Request, reply: &Reply) {
        match request {
            Request::Open { stream, .. } if reply.error.is_some() => {
                self.streams.remove(&stream.0);
            }
            Request::Open { stream, .. } => {
                if let Some(its) = self.streams.get_mut(&stream.0) {
                    its.state = End::Open
                }
            }
            Request::Send { stream, .. } => {
                let its = self.stream(*stream);
                its.sending = false;
                if reply.error.is_some() {
                    its.state = End::Closed
                }
            }
            // Its `Close` may be out already.
            Request::Recv { stream, .. } => {
                let its = self.streams.get_mut(&stream.0);
                let its = its.expect("the host answers a `Close` before the `Recv`");
                its.receiving = false;
                its.has_ended = reply.count == 0 || reply.error.is_some()
            }
            Request::Close { stream, .. } => {
                let its = self.streams.remove(&stream.0);
                let receiving = its.is_some_and(|its| its.receiving);
                assert!(!receiving, "the host answers a `Close` before the `Recv`")
            }
            Request::NextCommand { .. } => self.asking = false,
            Request::Report { .. } => {}
        }
    }
    /// Once the machine is over.
    pub(super) fn is_empty(&self) -> bool {
        self.jobs.is_empty() && self.offers.is_empty() && self.streams.is_empty()
    }
}

/// What no kernel here does yet, so no other test would miss these.
#[cfg(test)]
mod tests {
    use super::*;
    use carrick_wire::{Gpa, PersonalityName, Span, ThreadsWord};

    const DONE: Reply = Reply {
        count: 0,
        error: None,
    };
    const STREAM: StreamId = StreamId(7);
    const SOME: Span = Span { at: Gpa(0), len: 1 };
    const QUESTION: Request = Request::NextCommand { into: SOME };
    const CLOSE: Request = Request::Close {
        stream: STREAM,
        after: 1,
    };

    /// One stream is open.
    fn book() -> Book {
        let mut book = Book::default();
        book.tells(&Command {
            verb: Verb::Launch as u32,
            job: JobId(1),
            personality: PersonalityName::of(b"toy"),
            stdio: [Offer::NONE, Offer(1), Offer::NONE],
            payload: 0,
            image: 0,
            image_len: 0,
            most_threads: ThreadsWord::NO_LIMIT,
            _spare: 0,
        });
        let open = Request::Open {
            stream: STREAM,
            offer: Offer(1),
        };
        book.hears(&open);
        book.answers(&open, &DONE);
        book
    }
    #[test]
    #[should_panic = "the host knows no such stream"]
    fn a_send_beside_a_close() {
        let mut book = book();
        book.hears(&CLOSE);
        book.hears(&Request::Send {
            stream: STREAM,
            ring: SOME,
            first: 0,
        })
    }
    #[test]
    #[should_panic = "the host knows no such stream"]
    fn two_closes_at_once() {
        let mut book = book();
        book.hears(&CLOSE);
        book.hears(&CLOSE)
    }
    #[test]
    #[should_panic = "it asks for two commands at once"]
    fn two_questions_at_once() {
        let mut book = book();
        book.hears(&QUESTION);
        book.answers(&QUESTION, &DONE);
        book.hears(&QUESTION);
        book.hears(&QUESTION)
    }
}

//! What the [`Host`](super::Host) remembers, as `carrick`'s own does: which jobs run, what they were offered, and
//! which streams are open. So every test looks whether the kernel keeps its side of `carrick-wire`'s protocol.
use carrick_wire::{Command, JobId, News, Offer, Reply, Request, StreamId, Verb};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Book {
    /// How far each has come, until it is over.
    jobs: BTreeMap<u32, Job>,
    /// Whose they are, until the kernel opens them or their job is over.
    offers: BTreeMap<u32, JobId>,
    /// From the kernel's `Open` until the host has answered its `Close`.
    streams: BTreeMap<u32, Stream>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Job {
    Launched,
    Loaded,
}
struct Stream {
    job: JobId,
    state: End,
    /// The host has bytes of it, and hasn't said yet how many it takes.
    sending: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// Its `Open` isn't answered.
    Asked,
    Open,
    /// The host takes no more.
    Closed,
}

impl Book {
    pub(super) fn tells(&mut self, command: &Command) {
        if command.verb != Verb::Launch as u32 {
            return;
        }
        let id = command.job;
        let again = self.jobs.insert(id.0, Job::Launched).is_some();
        assert!(!again, "job {} runs already", id.0);
        let offers = command.stdio.into_iter();
        for offer in offers.filter(|offer| *offer != Offer::NONE) {
            self.offers.insert(offer.0, id);
        }
    }
    /// The kernel has just asked for this. Whatever is wrong with it is the kernel's mistake.
    pub(super) fn hears(&mut self, request: &Request) {
        match *request {
            Request::Open { stream, offer } => {
                let job = self.offers.remove(&offer.0);
                let new = Stream {
                    job: job.unwrap_or_else(|| panic!("it opens {offer:?}, which nobody offers")),
                    state: End::Asked,
                    sending: false,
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
                its.sending = true
            }
            Request::Recv { stream, .. } => {
                self.stream(stream);
            }
            Request::Close { stream } => {
                let sending = self.stream(stream).sending;
                assert!(
                    !sending,
                    "it closes {stream:?} while the host takes its bytes"
                )
            }
            Request::Report { job, news } => self.hears_news(job, news),
            Request::NextCommand { .. } => {}
        }
    }
    /// The host has answered its `Open`, and not its `Close`.
    fn stream(&mut self, id: StreamId) -> &mut Stream {
        let its = self.streams.get_mut(&id.0);
        its.filter(|its| its.state != End::Asked)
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
        let mut its = self.streams.values().filter(|its| its.job == id);
        assert!(
            its.all(|its| its.state != End::Asked),
            "job {} is over, and an `Open` of it isn't answered",
            id.0
        );
        // The real host forgets them now. If the kernel opened one after this, nobody would know it.
        self.offers.retain(|_, job| *job != id);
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
            Request::Close { stream } => {
                self.streams.remove(&stream.0);
            }
            Request::Recv { .. } | Request::Report { .. } | Request::NextCommand { .. } => {}
        }
    }
    /// Once the machine is over.
    pub(super) fn is_empty(&self) -> bool {
        self.jobs.is_empty() && self.offers.is_empty() && self.streams.is_empty()
    }
}

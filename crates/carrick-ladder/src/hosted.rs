//! What the tests of a whole kernel on the fake CPU share: how it boots, what the toy's programs are there, and a
//! host that does as it's told.
use crate::{
    fake_cpu::{Asked, FakeCpu, Host, Setup, Step},
    toy::{EXIT, TOY, Toy, WRITE_LINE},
};
use carrick_arch::CpuId;
use carrick_kernel::run;
use carrick_wire::{
    BootRecord, Command, End, HostError, How, JobId, News, Offer, PersonalityName, Reply, Request,
    Span, StreamId, Verb, bytes_of,
};
use std::collections::BTreeMap;

pub const PAGE: usize = 4096;
/// Where the toy puts a program. The rest of that page is zeros.
pub const CODE: u64 = 0x1_0000;
/// Three places in those zeros, where a test can hold whoever comes there.
pub const HERE: u64 = CODE + 1024;
pub const THERE: u64 = CODE + 2048;
pub const WAIT: u64 = CODE + 3072;
pub const EXITED: News = News::Ended(End {
    how: How::Exited,
    code: 0,
});
pub const DONE: Reply = Reply {
    count: 0,
    error: None,
};
pub fn refused(why: HostError) -> Reply {
    Reply {
        count: 0,
        error: Some(why),
    }
}
pub fn took(bytes: usize) -> Reply {
    Reply {
        count: bytes as u64,
        error: None,
    }
}

/// What a host answers that does as it's told.
pub fn right(request: &Request) -> Reply {
    if let Request::Send { from, .. } = request {
        took(from.len as usize)
    } else {
        DONE
    }
}

pub fn boot(cpus: u32) -> Host {
    boot_with(cpus, 64 << 20, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| kinds.add(at, Toy::new(|| ())))
    })
}
/// A kernel that has other personalities, or less memory.
pub fn boot_with(cpus: u32, ram: u64, main: fn(&'static BootRecord, CpuId) -> !) -> Host {
    let setup = Setup {
        cpus,
        ram,
        drain: |_| unreachable!("the kernel has its own"),
    };
    Host::boot(setup, main)
}
/// Which CPU is held there.
pub fn only_one_is_at(host: &Host, at: u64) -> CpuId {
    match host.held()[..] {
        [(cpu, there)] if there == at => cpu,
        ref held => panic!("one CPU should be at {at:#x}, and nobody anywhere else: {held:x?}"),
    }
}
pub fn write(at: u64, len: usize) -> Step {
    Step::Call([WRITE_LINE, at, len as u64])
}
pub const LEAVE: Step = Step::Call([EXIT, 0, 0]);
pub fn code(steps: &[Step]) -> Vec<u8> {
    let words = steps.iter().map(|step| step.words());
    words.flat_map(|words| bytes_of(&words).to_vec()).collect()
}
/// The page that a program finds itself in.
pub fn page(code: &[u8]) -> Vec<u8> {
    let mut page = code.to_vec();
    page.resize(PAGE, 0);
    page
}
/// The numbers of its offers for standard input, output and error. 0 is none.
pub fn launch(host: &mut Host, job: u32, stdio: [u32; 3], code: &[u8]) {
    let command = Command {
        verb: Verb::Launch as u32,
        job: JobId(job),
        personality: TOY,
        stdio: stdio.map(Offer),
        payload: code.len() as u32,
    };
    let wanted = host.command(&command, code);
    assert!(wanted, "the kernel sleeps, and wants no command")
}
pub fn kill(host: &mut Host, job: u32) {
    tell(host, Verb::Kill, job)
}
/// The kernel may still have programs, and then they send more.
pub fn stop_beside(host: &mut Host) {
    tell(host, Verb::Stop, 0)
}
/// When no program is there any more. The kernel says itself whether every slot and every stream's number is
/// back.
pub fn stop(mut host: Host) {
    stop_beside(&mut host);
    host.wait_for_the_end()
}
fn tell(host: &mut Host, verb: Verb, job: u32) {
    let command = Command {
        verb: verb as u32,
        job: JobId(job),
        personality: PersonalityName::of(b""),
        stdio: [Offer::NONE; 3],
        payload: 0,
    };
    let wanted = host.command(&command, &[]);
    assert!(wanted, "the kernel sleeps, and wants no command")
}

/// A host that is as slow as one can be: it takes bytes only when the kernel sleeps, and no more than `most` at
/// a time. It answers the rest at once.
pub struct Slow {
    most: usize,
    /// What it has got from each stream that is open.
    pub open: BTreeMap<u32, Vec<u8>>,
    /// From those that are closed, in the order in which that happened.
    pub closed: Vec<Vec<u8>>,
    /// Of which job.
    pub news: Vec<(u32, News)>,
    /// What it hasn't answered.
    sends: Vec<(StreamId, Span, Asked)>,
    /// How many there ever were.
    pub sent: usize,
}
impl Slow {
    pub fn new(most: usize) -> Slow {
        Slow {
            most,
            open: BTreeMap::new(),
            closed: Vec::new(),
            news: Vec::new(),
            sends: Vec::new(),
            sent: 0,
        }
    }
    /// Until the kernel sleeps and wants nothing more. `see` sees each request before it is answered.
    pub fn serve(&mut self, host: &mut Host, mut see: impl FnMut(&Slow, &Request)) {
        loop {
            if let Some(asked) = host.next_request() {
                see(self, &asked.request);
                self.take(host, asked);
            } else if !self.sends.is_empty() {
                self.take_bytes(host)
            } else {
                return;
            }
        }
    }
    /// Until this has been said of that job. Some program may go on for ever, so nobody can wait for the kernel
    /// to sleep.
    pub fn serve_until(&mut self, host: &mut Host, job: u32, news: News) {
        while !self.news.contains(&(job, news)) {
            let asked = host.next_request();
            self.take(
                host,
                asked.expect("the kernel sleeps, and hasn't said that"),
            )
        }
    }
    /// Without an answer. Another CPU may have sent its report before that.
    pub fn keep_the_open(&mut self, host: &mut Host) -> Asked {
        loop {
            let asked = host.next_request().expect("the kernel opens the stream");
            if let Request::Open { .. } = asked.request {
                return asked;
            }
            self.take(host, asked)
        }
    }
    pub fn take(&mut self, host: &mut Host, asked: Asked) {
        match asked.request {
            Request::Open { stream, .. } => {
                let new = self.open.insert(stream.0, Vec::new()).is_none();
                assert!(new, "{stream:?} is open already")
            }
            Request::Close { stream } => {
                let bytes = self.open.remove(&stream.0);
                self.closed.push(bytes.expect("closes what isn't open"));
                let out = self.sends.iter().any(|(its, ..)| *its == stream);
                assert!(!out, "it closes a stream while the host takes its bytes")
            }
            Request::Send { stream, from } => {
                self.sent += 1;
                return self.sends.push((stream, from, asked));
            }
            Request::Report { job, news } => self.news.push((job.0, news)),
            Request::Recv { .. } | Request::NextCommand { .. } => unreachable!("nobody reads"),
        }
        host.answer(asked, DONE)
    }
    /// The oldest one's.
    pub fn take_bytes(&mut self, host: &mut Host) {
        let (stream, from, asked) = self.sends.remove(0);
        let bytes = host.bytes(from);
        let some = &bytes[..bytes.len().min(self.most)];
        let to = self.open.get_mut(&stream.0);
        to.expect("sends to what isn't open").extend(some);
        host.answer(asked, took(some.len()))
    }
}

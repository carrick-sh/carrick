//! Streams that are shared, refused and closed, with a host that is slow and breaks its rules. The kernel is
//! the one that ships, on the fake CPU. The programs are the toy's.
//!
//! The host answers when a test says so. So "the kernel doesn't do that yet" is a kernel that sleeps, and not
//! some time in which nothing came.
use carrick_kernel::run;
use carrick_ladder::{
    alone::{alone, stops},
    fake_cpu::{Asked, FakeCpu, Host, Setup, Step},
    toy::{EXIT, Refusal, START_BESIDE, TOY, Toy, WRITE_LINE},
};
use carrick_wire::{
    Command, End, HostError, How, JobId, News, Offer, PersonalityName, Reply, Request, Span,
    StartError, StreamId, Verb, bytes_of,
};
use std::collections::BTreeMap;

const PAGE: usize = 4096;
/// Where the toy puts a program. The rest of that page is zeros.
const CODE: u64 = 0x1_0000;
const EXITED: News = News::Ended(End {
    how: How::Exited,
    code: 0,
});
const DONE: Reply = Reply {
    count: 0,
    error: None,
};
fn refused(why: HostError) -> Reply {
    Reply {
        count: 0,
        error: Some(why),
    }
}
fn took(bytes: usize) -> Reply {
    Reply {
        count: bytes as u64,
        error: None,
    }
}

/// What a host answers that does as it's told.
fn right(request: &Request) -> Reply {
    if let Request::Send { from, .. } = request {
        took(from.len as usize)
    } else {
        DONE
    }
}

fn boot(cpus: u32) -> Host {
    let setup = Setup {
        cpus,
        ram: 64 << 20,
        drain: |_| unreachable!("the kernel has its own"),
    };
    Host::boot(setup, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| kinds.add(at, Toy::new(|| ())))
    })
}
fn write(at: u64, len: usize) -> Step {
    Step::Call([WRITE_LINE, at, len as u64])
}
const LEAVE: Step = Step::Call([EXIT, 0, 0]);
fn code(steps: &[Step]) -> Vec<u8> {
    let words = steps.iter().map(|step| step.words());
    words.flat_map(|words| bytes_of(&words).to_vec()).collect()
}
/// The page that a program finds itself in.
fn page(code: &[u8]) -> Vec<u8> {
    let mut page = code.to_vec();
    page.resize(PAGE, 0);
    page
}
/// The numbers of its offers for standard input, output and error. 0 is none.
fn launch(host: &mut Host, job: u32, stdio: [u32; 3], code: &[u8]) {
    let command = Command {
        verb: Verb::Launch as u32,
        job: JobId(job),
        personality: TOY,
        stdio: stdio.map(Offer),
        payload: code.len() as u32,
    };
    host.command(&command, code)
}
/// The kernel says itself whether every slot and every stream's number is back.
fn stop(mut host: Host) {
    let command = Command {
        verb: Verb::Stop as u32,
        job: JobId(0),
        personality: PersonalityName::of(b""),
        stdio: [Offer::NONE; 3],
        payload: 0,
    };
    host.command(&command, &[]);
    host.wait_for_the_end()
}

/// A host that is as slow as one can be: it takes bytes only when the kernel sleeps, and no more than `most` at
/// a time. It answers the rest at once.
struct Slow {
    most: usize,
    /// What it has got from each stream that is open.
    open: BTreeMap<u32, Vec<u8>>,
    /// From those that are closed, in the order in which that happened.
    closed: Vec<Vec<u8>>,
    news: Vec<News>,
    /// What it hasn't answered.
    sends: Vec<(StreamId, Span, Asked)>,
    /// How many there ever were.
    sent: usize,
}
impl Slow {
    fn new(most: usize) -> Slow {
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
    fn serve(&mut self, host: &mut Host, mut see: impl FnMut(&Slow, &Request)) {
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
    /// Without an answer. Another CPU may have sent its report before that.
    fn keep_the_open(&mut self, host: &mut Host) -> Asked {
        loop {
            let asked = host.next_request().expect("the kernel opens the stream");
            if let Request::Open { .. } = asked.request {
                return asked;
            }
            self.take(host, asked)
        }
    }
    fn take(&mut self, host: &mut Host, asked: Asked) {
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
            Request::Report { news, .. } => self.news.push(news),
            Request::Recv { .. } | Request::NextCommand { .. } => unreachable!("nobody reads"),
        }
        host.answer(asked, DONE)
    }
    /// The oldest one's.
    fn take_bytes(&mut self, host: &mut Host) {
        let (stream, from, asked) = self.sends.remove(0);
        let bytes = host.bytes(from);
        let some = &bytes[..bytes.len().min(self.most)];
        let to = self.open.get_mut(&stream.0);
        to.expect("sends to what isn't open").extend(some);
        host.answer(asked, took(some.len()))
    }
}

/// Whoever hears that a program is over has all of its output. Its output is its second stream here, so a job
/// that only looks after its first one shows too.
#[test]
fn the_exit_report_follows_the_output() {
    alone("the_exit_report_follows_the_output", || {
        let mut host = boot(2);
        let code = code(&[write(CODE, PAGE), write(CODE, PAGE), write(CODE, 10), LEAVE]);
        let all = [&*page(&code), &page(&code), &code[..10]].concat();
        launch(&mut host, 1, [1, 2, 0], &code);
        let mut slow = Slow::new(1000);
        slow.serve(&mut host, |slow, request| {
            if let Request::Report { news: EXITED, .. } = request {
                let has: usize = slow.open.values().chain(&slow.closed).map(Vec::len).sum();
                assert_eq!(
                    has,
                    all.len(),
                    "the program is over, and its output isn't here"
                );
            }
        });
        assert_eq!(slow.news, [News::Loaded, EXITED]);
        slow.closed.sort_by_key(Vec::len);
        assert!(slow.closed == [vec![], all], "the output is wrong");
        stop(host)
    })
}
/// On one CPU nothing depends on who is faster. The control thread asks for its next command and opens three
/// streams, and the host hears of all four at once.
#[test]
fn one_doorbell_for_a_batch() {
    alone("one_doorbell_for_a_batch", || {
        let mut host = boot(1);
        assert!(host.next_request().is_none(), "nobody runs yet");
        let before = host.bells();
        launch(&mut host, 1, [1, 2, 3], &code(&[LEAVE]));
        let mut asked = Vec::new();
        while let Some(one) = host.next_request() {
            asked.push(one)
        }
        let what: Vec<_> = asked.iter().map(|asked| asked.request).collect();
        let loaded = Request::Report {
            job: JobId(1),
            news: News::Loaded,
        };
        let open = |n| Request::Open {
            stream: StreamId(n),
            offer: Offer(n + 1),
        };
        assert_eq!(what, [open(0), open(1), open(2), loaded]);
        assert_eq!(host.bells() - before, 2, "how often it rang for them");
        for one in asked {
            host.answer(one, DONE)
        }
        while let Some(one) = host.next_request() {
            host.answer(one, DONE)
        }
        stop(host)
    })
}
/// The program writes ten times before the host has opened its stream. Then all of that goes at once.
#[test]
fn writes_share_a_send() {
    alone("writes_share_a_send", || {
        let mut host = boot(1);
        let again = Step::Repeat { back: 1, times: 9 };
        let code = code(&[write(CODE, 300), again, LEAVE]);
        launch(&mut host, 1, [0, 1, 0], &code);
        let mut slow = Slow::new(PAGE);
        let open = slow.keep_the_open(&mut host);
        slow.serve(&mut host, |_, request| {
            assert!(
                !matches!(request, Request::Send { .. }),
                "it isn't open yet"
            )
        });
        slow.take(&mut host, open);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.sent, 1, "how often ten writes went to the host");
        assert_eq!(slow.closed, [page(&code)[..300].repeat(10)]);
        stop(host)
    })
}
/// A program and its child write into one stream, and the program ends first. Each one's lines are whole and in
/// order, and the stream closes when the second one is over.
#[test]
fn two_writers_keep_their_lines_whole() {
    const TIMES: u64 = 400;
    /// The first writer's bytes are small numbers, and the second one's are big.
    const LINE: usize = 40;
    let line = |first: u8| -> Vec<u8> { (first..).take(LINE).collect() };
    let writer = |line_at: usize, times: u64| {
        let back = Step::Repeat { back: 1, times };
        [write(CODE + line_at as u64, LINE), back, LEAVE]
    };
    let steps = |n: usize| n * Step::LEN as usize;
    let child = [code(&writer(steps(3), 2 * TIMES - 1)), line(200)].concat();
    let own = steps(4) + child.len();
    let mut both = code(&[Step::Call([
        START_BESIDE,
        CODE + steps(4) as u64,
        child.len() as u64,
    ])]);
    both.extend(code(&writer(own, TIMES - 1)));
    both.extend([child, line(1)].concat());
    alone("two_writers_keep_their_lines_whole", || {
        let mut host = boot(2);
        launch(&mut host, 1, [0, 1, 0], &both);
        let mut slow = Slow::new(1000);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [News::Loaded, EXITED]);
        let [all] = &*slow.closed else {
            panic!("one stream, closed once: {}", slow.closed.len())
        };
        for (first, times) in [(1, TIMES), (200, 2 * TIMES)] {
            let its = |byte: &u8| (*byte >= 200) == (first == 200);
            let got: Vec<u8> = all.iter().copied().filter(its).collect();
            let wanted = line(first).repeat(times as usize);
            assert!(got == wanted, "two writers got in each other's way")
        }
        stop(host)
    })
}
/// A program leaves, and its child still has the stream. That one writes more than the host takes at once, and
/// leaves too.
#[test]
fn the_last_end_closes_after_the_bytes() {
    alone("the_last_end_closes_after_the_bytes", || {
        let mut host = boot(2);
        let child = code(&[write(CODE, PAGE), write(CODE, 500), LEAVE]);
        let start = [START_BESIDE, CODE + 2 * Step::LEN, child.len() as u64];
        let code = [code(&[Step::Call(start), LEAVE]), child.clone()].concat();
        launch(&mut host, 1, [0, 1, 0], &code);
        let mut slow = Slow::new(1000);
        let mut over = false;
        slow.serve(&mut host, |slow, request| {
            over |= matches!(request, Request::Report { news: EXITED, .. });
            if let Request::Close { stream } = request {
                let has = slow.open[&stream.0].len();
                assert_eq!(has, PAGE + 500, "the stream closed without its last bytes")
            }
        });
        assert!(over, "the program is over");
        let page = page(&child);
        assert_eq!(slow.closed, [[&page[..], &page[..500]].concat()]);
        stop(host)
    })
}
/// The program hears that nobody wants its output, and the host never hears of the stream again.
#[test]
fn an_open_that_the_host_refuses() {
    alone("an_open_that_the_host_refuses", || {
        let mut host = boot(2);
        let until_it_fails = Step::Until {
            back: 1,
            n: Refusal::NoOutput as u64,
        };
        let code = code(&[write(CODE, 1000), until_it_fails, LEAVE]);
        launch(&mut host, 1, [0, 1, 0], &code);
        let mut slow = Slow::new(PAGE);
        let open = slow.keep_the_open(&mut host);
        host.answer(open, refused(HostError::Denied));
        slow.serve(&mut host, |_, request| {
            let report = matches!(request, Request::Report { .. });
            assert!(report, "the host knows no such stream: {request:?}")
        });
        assert_eq!(slow.news, [News::Loaded, EXITED]);
        stop(host)
    })
}

/// The program hears how much has gone, as if it had asked for no more than that.
#[test]
fn a_write_that_faults_halfway() {
    alone("a_write_that_faults_halfway", || {
        // Its own page and its stack's, and then nothing.
        const END: u64 = CODE + 2 * PAGE as u64;
        let mut host = boot(1);
        let until_it_hears = Step::Until { back: 1, n: 10 };
        let code = code(&[write(END - 10, 30), until_it_hears, LEAVE]);
        launch(&mut host, 1, [0, 1, 0], &code);
        let mut slow = Slow::new(PAGE);
        slow.serve(&mut host, |slow, request| {
            let all: usize = slow.open.values().map(Vec::len).sum();
            let more = matches!(request, Request::Send { .. }) && all > 0;
            assert!(!more, "the program didn't hear that its bytes are gone")
        });
        assert_eq!(slow.news, [News::Loaded, EXITED]);
        assert_eq!(slow.closed, [vec![0; 10]]);
        stop(host)
    })
}
/// Two programs write into one stream on two CPUs, and the host closes its end. One of them may be copying just
/// then. Those bytes will never go, and nobody waits for them.
#[test]
fn a_host_that_closes_beside_a_writer() {
    alone("a_host_that_closes_beside_a_writer", || {
        let mut host = boot(2);
        let until_it_fails = Step::Until {
            back: 1,
            n: Refusal::NoOutput as u64,
        };
        let writer = [write(CODE, 1000), until_it_fails, LEAVE];
        let child = CODE + Step::LEN;
        let beside = Step::Call([START_BESIDE, child, 3 * Step::LEN]);
        let code = code(&[&[beside][..], &writer].concat());
        for job in 1..=300 {
            launch(&mut host, job, [0, 1, 0], &code);
            let (mut sends, mut news) = (0, Vec::new());
            while let Some(asked) = host.next_request() {
                let mut reply = right(&asked.request);
                if let Request::Send { .. } = asked.request {
                    sends += 1;
                    let last = 1 + job % 8;
                    assert!(sends <= last, "the host takes no more, and gets more");
                    reply.error = (sends == last).then_some(HostError::Closed)
                }
                if let Request::Report { news: new, .. } = asked.request {
                    news.push(new)
                }
                host.answer(asked, reply)
            }
            assert_eq!(news, [News::Loaded, EXITED]);
        }
        stop(host)
    })
}

/// One line, with a host that answers this request wrongly.
fn lie(which: fn(&Request) -> bool, answer: Reply) {
    let mut host = boot(1);
    launch(&mut host, 1, [0, 1, 0], &code(&[write(CODE, 100), LEAVE]));
    while let Some(asked) = host.next_request() {
        let lies = which(&asked.request);
        let reply = if lies { answer } else { right(&asked.request) };
        host.answer(asked, reply)
    }
}
#[test]
fn a_reply_that_claims_too_much_stops_the_kernel() {
    let why = "SLOT: the host took more bytes than there were";
    stops("a_reply_that_claims_too_much_stops_the_kernel", why, || {
        lie(|request| matches!(request, Request::Send { .. }), took(101))
    })
}
#[test]
fn a_reply_of_nothing_stops_the_kernel() {
    let why = "SLOT: the host took no bytes, and doesn't say why";
    stops("a_reply_of_nothing_stops_the_kernel", why, || {
        lie(|request| matches!(request, Request::Send { .. }), DONE)
    })
}
const CANT: &str = "SLOT: the host refused what it can't refuse";
#[test]
fn a_report_that_is_refused_stops_the_kernel() {
    stops("a_report_that_is_refused_stops_the_kernel", CANT, || {
        let failed = refused(HostError::Failed);
        lie(|request| matches!(request, Request::Report { .. }), failed)
    })
}
#[test]
fn a_close_that_is_refused_stops_the_kernel() {
    stops("a_close_that_is_refused_stops_the_kernel", CANT, || {
        let failed = refused(HostError::Failed);
        lie(|request| matches!(request, Request::Close { .. }), failed)
    })
}

/// The host forgets no stream, so the kernel runs out of numbers. A launch hears of it, and the machine goes on.
#[test]
fn no_stream_left_is_no_memory() {
    /// As many as the slots will do for.
    const STREAMS: usize = (carrick_wire::SLOTS - 2) / 3;
    alone("no_stream_left_is_no_memory", || {
        let mut host = boot(2);
        let code = code(&[LEAVE]);
        let mut closes = Vec::new();
        let run = |host: &mut Host, closes: &mut Vec<Asked>| {
            launch(host, 1, [1, 2, 3], &code);
            let mut last = None;
            while let Some(asked) = host.next_request() {
                if let Request::Report { news, .. } = asked.request {
                    last = Some(news)
                }
                if let Request::Close { .. } = asked.request {
                    closes.push(asked)
                } else {
                    host.answer(asked, DONE)
                }
            }
            last
        };
        for _ in 0..STREAMS / 3 {
            assert_eq!(run(&mut host, &mut closes), Some(EXITED));
        }
        assert_eq!(closes.len(), STREAMS / 3 * 3);
        let none = Some(News::NotStarted(StartError::NoMemory));
        assert_eq!(run(&mut host, &mut closes), none, "without a stream left");
        for close in closes.drain(..) {
            host.answer(close, DONE)
        }
        assert_eq!(run(&mut host, &mut closes), Some(EXITED), "they are back");
        for close in closes.drain(..) {
            host.answer(close, DONE)
        }
        stop(host)
    })
}

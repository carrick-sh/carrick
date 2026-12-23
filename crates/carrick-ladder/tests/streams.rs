//! Streams that are shared, refused and closed, with a host that is slow and breaks its rules. The kernel is
//! the one that ships, on the fake CPU. The programs are the toy's.
//!
//! The host answers when a test says so. So "the kernel doesn't do that yet" is a kernel that sleeps, and not
//! some time in which nothing came.
use carrick_arch::CpuId;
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
/// Three places in those zeros, where a test can hold whoever comes there.
const HERE: u64 = CODE + 1024;
const THERE: u64 = CODE + 2048;
const WAIT: u64 = CODE + 3072;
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
/// Which CPU is held there.
fn only_one_is_at(host: &Host, at: u64) -> CpuId {
    match host.held()[..] {
        [(cpu, there)] if there == at => cpu,
        ref held => panic!("one CPU should be at {at:#x}, and nobody anywhere else: {held:x?}"),
    }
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
    let wanted = host.command(&command, code);
    assert!(wanted, "the kernel sleeps, and wants no command")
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
    let wanted = host.command(&command, &[]);
    assert!(wanted, "the kernel sleeps, and wants no command");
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
/// What a writer writes again and again. The first writer's bytes are small numbers, and the second one's are big.
fn line(first: u8) -> Vec<u8> {
    const LINE: u8 = 32;
    (first..first + LINE).collect()
}
const FIRST: u8 = 1;
const SECOND: u8 = 200;
/// A program that writes its line so many times. If `child` isn't 0, it has a child that writes the other line so
/// many times, into the same stream. It comes to `WAIT` first, and to `OWN_LINE` with its first line.
fn writers(times: u64, child: u64) -> Vec<u8> {
    let writer = |line_at: usize, line: &[u8], times: u64| {
        let back = Step::Repeat {
            back: 1,
            times: times - 1,
        };
        code(&[write(CODE + line_at as u64, line.len()), back, LEAVE])
    };
    let steps = |n: usize| n * Step::LEN as usize;
    if child == 0 {
        return [writer(steps(3), &line(FIRST), times), line(FIRST)].concat();
    }
    let child = [writer(steps(3), &line(SECOND), child), line(SECOND)].concat();
    let start = [START_BESIDE, CODE + steps(5) as u64, child.len() as u64];
    let own_line = steps(5) + child.len();
    assert_eq!(CODE + own_line as u64, OWN_LINE);
    let own = writer(own_line, &line(FIRST), times);
    let first = code(&[Step::Load(WAIT), Step::Call(start)]);
    [first, own, child, line(FIRST)].concat()
}
/// Behind eight steps and the child's line. The child's own code and line are shorter than that.
const OWN_LINE: u64 = CODE + 8 * Step::LEN + 32;
/// What each of the two has written, in the order in which it came. And what each should have written.
fn sorted(all: &[u8], times: u64, child: u64) -> [(Vec<u8>, Vec<u8>); 2] {
    [(FIRST, times), (SECOND, child)].map(|(first, times)| {
        let its = |byte: &u8| (*byte >= SECOND) == (first == SECOND);
        let got = all.iter().copied().filter(its).collect();
        (got, line(first).repeat(times as usize))
    })
}
/// A program and its child write into one stream, and the program ends first. Each one's lines are whole and in
/// order, and the stream closes when the second one is over. The child comes with its first line while the
/// program copies its own.
#[test]
fn two_writers_keep_their_lines_whole() {
    alone("two_writers_keep_their_lines_whole", || {
        let mut host = boot(2);
        let mut slow = Slow::new(1000);
        host.hold(WAIT);
        launch(&mut host, 1, [0, 1, 0], &writers(400, 800));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, WAIT);
        // Not sooner, because its line is loaded with its code.
        host.hold(OWN_LINE);
        host.let_go(WAIT);
        slow.serve(&mut host, |_, _| ());
        // The other CPU sleeps, so the child has got as far as it can.
        only_one_is_at(&host, OWN_LINE);
        host.let_go(OWN_LINE);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news, [News::Loaded, EXITED]);
        let [all] = &*slow.closed else {
            panic!("one stream, closed once: {}", slow.closed.len())
        };
        for (got, wanted) in sorted(all, 400, 800) {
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
/// A program copies its line into a stream, and the host closes its end just then. Those bytes will never go, and
/// nobody waits for them. Another program has the stream too, and the host answers what that one has sent.
#[test]
fn a_host_that_closes_beside_a_writer() {
    alone("a_host_that_closes_beside_a_writer", || {
        const LINE: usize = 100;
        let until_it_fails = Step::Until {
            back: 1,
            n: Refusal::NoOutput as u64,
        };
        let child = [write(THERE, LINE), until_it_fails, LEAVE];
        let start = [START_BESIDE, CODE + 6 * Step::LEN, 3 * Step::LEN];
        let own = [
            write(HERE, LINE),
            Step::Call(start),
            Step::Load(WAIT),
            write(HERE, LINE),
            until_it_fails,
            LEAVE,
        ];
        let code = code(&[&own[..], &child].concat());
        let mut host = boot(2);
        for job in 1..=100 {
            for at in [HERE, THERE, WAIT] {
                host.hold(at)
            }
            launch(&mut host, job, [0, 1, 0], &code);
            while let Some(asked) = host.next_request() {
                host.answer(asked, DONE)
            }
            // The stream is open, or will be before this CPU does anything else. So the line goes out from here.
            only_one_is_at(&host, HERE);
            host.let_go(HERE);
            let send = host.next_request().expect("the line goes to the host");
            assert!(matches!(send.request, Request::Send { .. }), "{send:?}");
            // The program has its CPU until the child has the other one.
            assert!(host.next_request().is_none(), "one request at a time");
            host.let_go(WAIT);
            assert!(host.next_request().is_none(), "one request at a time");
            let copies = only_one_is_at(&host, THERE);
            assert_ne!(copies, send.cpu, "nobody else hears what the host says");

            let mut closed = took(LINE);
            closed.error = Some(HostError::Closed);
            host.answer(send, closed);
            assert!(host.next_request().is_none(), "somebody still copies");
            host.let_go(THERE);
            let (mut closes, mut over) = (0, 0);
            while let Some(asked) = host.next_request() {
                match asked.request {
                    Request::Close { .. } => closes += 1,
                    Request::Report { news: EXITED, .. } => over += 1,
                    Request::Send { .. } => panic!("the host takes no more, and gets more"),
                    Request::Open { .. }
                    | Request::Report { .. }
                    | Request::Recv { .. }
                    | Request::NextCommand { .. } => unreachable!("one program, and it ends"),
                }
                host.answer(asked, DONE)
            }
            assert_eq!((closes, over), (1, 1));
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

/// The same numbers each time. Which request comes when is still up to the CPUs.
struct Dice(u64);
impl Dice {
    /// Less than `n`. This is Marsaglia's xorshift.
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}
/// What the host knows of a program.
struct Known {
    times: u64,
    child: u64,
    loaded: bool,
}
/// Its streams' offers have the job's number.
struct Out {
    job: u32,
    bytes: Vec<u8>,
    closed: bool,
}
/// Many programs side by side, on four CPUs. The host answers in any order, takes parts, refuses streams and
/// closes them. What it does take is right, and it is there before it hears that the program is over.
#[test]
fn a_host_that_answers_in_any_order() {
    const JOBS: u32 = 400;
    alone("a_host_that_answers_in_any_order", || {
        let mut host = boot(4);
        let mut dice = Dice(4434);
        let mut kept: Vec<Asked> = Vec::new();
        let (mut jobs, mut open) = (BTreeMap::new(), BTreeMap::new());
        let (mut over, mut next) = (0, 1);
        loop {
            let running = next - 1 - over;
            if next <= JOBS && running < 20 && dice.below(4) == 0 {
                let (times, child) = (1 + dice.below(300) as u64, dice.below(3) as u64 * 100);
                let stdio = [0, next, [0, next][dice.below(2)]];
                launch(&mut host, next, stdio, &writers(times, child));
                let new = Known {
                    times,
                    child,
                    loaded: false,
                };
                jobs.insert(next, new);
                next += 1;
            }
            let more = if kept.is_empty() || dice.below(3) > 0 {
                host.next_request()
            } else {
                None
            };
            if let Some(asked) = more {
                kept.push(asked);
                continue;
            }
            if kept.is_empty() {
                // The kernel sleeps, and the host owes it nothing.
                assert_eq!(next - 1, over, "a program never ends");
                if over == JOBS {
                    break;
                }
                continue;
            }
            let asked = kept.swap_remove(dice.below(kept.len()));
            let mut reply = right(&asked.request);
            match asked.request {
                Request::Open { stream, offer } => {
                    if dice.below(6) == 0 {
                        reply = refused(HostError::Denied)
                    } else {
                        let new = Out {
                            job: offer.0,
                            bytes: Vec::new(),
                            closed: false,
                        };
                        assert!(open.insert(stream.0, new).is_none(), "it's open already")
                    }
                }
                Request::Send { stream, from } => {
                    let out = open
                        .get_mut(&stream.0)
                        .expect("the host knows no such stream");
                    assert!(!out.closed, "the host takes no more, and gets more");
                    let mut bytes = host.bytes(from);
                    if dice.below(2) == 0 {
                        bytes.truncate(1 + dice.below(bytes.len()))
                    }
                    out.closed = dice.below(20) == 0;
                    out.bytes.extend(&bytes);
                    reply = took(bytes.len());
                    reply.error = out.closed.then_some(HostError::Closed)
                }
                Request::Report { job, news } => {
                    let known: &mut Known = jobs.get_mut(&job.0).expect("a job that isn't over");
                    if news == News::Loaded {
                        assert!(!known.loaded, "it's loaded twice");
                        known.loaded = true
                    } else {
                        assert!(known.loaded && news == EXITED, "{news:?}");
                        for out in open.values().filter(|out| out.job == job.0 && !out.closed) {
                            let [(got, wanted), _] = sorted(&out.bytes, known.times, known.child);
                            assert!(
                                got == wanted,
                                "the program is over, and its output isn't here"
                            )
                        }
                        over += 1
                    }
                }
                Request::Close { stream } => {
                    let out = open
                        .remove(&stream.0)
                        .expect("the host knows no such stream");
                    let known = &jobs[&out.job];
                    for (got, wanted) in sorted(&out.bytes, known.times, known.child) {
                        let right = if out.closed {
                            wanted.starts_with(&got)
                        } else {
                            got == wanted
                        };
                        assert!(right, "the stream closed with the wrong bytes")
                    }
                }
                Request::Recv { .. } | Request::NextCommand { .. } => unreachable!("nobody reads"),
            }
            host.answer(asked, reply)
        }
        assert!(open.is_empty(), "streams that nobody has closed");
        stop(host)
    })
}

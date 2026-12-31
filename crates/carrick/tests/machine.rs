//! The host library on real hypervisors. The kernel is `peer`, which does what a script says, so each test
//! writes down exactly what the kernel's end of the wire does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::*;
use carrick_bare::{
    HangLimit, build_kernel, if_it_hangs,
    peer::{COMMAND_LEN, PERSONALITY, Step, data},
};
use carrick_wire::{
    Gpa, HostError, JobId, MOST_BYTES, News, Offer, Racy, Request, SLOTS, Slot, Span, StreamId,
    bytes_of,
};
use std::{
    io::{self, Read, Write},
    sync::{Arc, LazyLock},
    thread,
    time::{Duration, Instant, SystemTime},
};

#[path = "machine/output.rs"]
mod output;
#[path = "machine/process.rs"]
mod process;

static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-bare", "peer"));
const RAM: u64 = 64 << 20;
const RAM_END: u64 = carrick_machine::RAM_BASE.0 + RAM;
/// Far longer than any test takes, on a slow and busy host too. A planted mistake may make a test wait for ever, so
/// there it's shorter.
const LIMIT: HangLimit = HangLimit::secs(if cfg!(carrick_planted) { 20 } else { 60 });
/// How long the kernel has to answer whoever stops the machine or ends a program. That is more than the whole test has. If both had the
/// same, it would be luck which of them is over first, and a test that hangs would end in other words each time.
const ANSWERS: HangLimit = HangLimit::secs(if cfg!(carrick_planted) { 40 } else { 120 });

fn alone(test: impl FnOnce() + Send + 'static) {
    // A build that waits for another one isn't what the test is timed for.
    LazyLock::force(&KERNEL);
    carrick_bare::alone(LIMIT, test)
}
fn machine() -> Machine {
    let machine = builder(KERNEL.clone()).start(LIMIT.time() / 2);
    let machine = machine.expect("a machine");
    let watched = machine.watched();
    if_it_hangs(move |says| watched.gives_up(LIMIT.time(), says));
    machine
}
fn builder(kernel: Vec<u8>) -> Builder {
    Machine::builder(System::from_kernel_file(kernel)).memory(RAM)
}

#[repr(align(128))]
struct Bytes([u8; 128]);
/// The request, as it lies in its slot. What it sends fills its ring.
fn slot(request: Request) -> [u8; 128] {
    if let Request::Send { ring, first, .. } = request {
        slot_after(first + u64::from(ring.len), request)
    } else {
        slot_after(0, request)
    }
}
/// Its stream has had so many bytes in all.
fn slot_after(written: u64, request: Request) -> [u8; 128] {
    let mut bytes = Bytes([0; 128]);
    let place = Racy::of(&mut bytes.0);
    let place = place.view::<Slot>(0).expect("aligned");
    place.ask(&request);
    place.wrote(written);
    bytes.0
}
/// What the host reads in a slot with these bytes.
fn asked_in(bytes: [u8; 128]) -> Option<Request> {
    let mut bytes = Bytes(bytes);
    let place = Racy::of(&mut bytes.0);
    place.view::<Slot>(0).expect("aligned").asked().ok()
}
fn send_all(stream: u32, ring: Span) -> Request {
    Request::Send {
        stream: StreamId(stream),
        ring,
        first: 0,
    }
}
/// Bytes of [`data`].
fn span(at: u32, len: u32) -> Span {
    let at = Gpa(data(RAM_END).0 + u64::from(at));
    Span { at, len }
}

#[derive(Clone, Default)]
struct Script(Vec<Step>);
impl Script {
    fn step(mut self, what: u32, n: u32, some: &[u8]) -> Script {
        let mut bytes = [0; 128];
        bytes[..some.len()].copy_from_slice(some);
        self.0.push(Step { what, n, bytes });
        self
    }
    fn on(self, cpu: u32) -> Script {
        self.step(Step::ON, cpu, &[])
    }
    fn put(self, at: u32, bytes: &[u8]) -> Script {
        let pieces = (at..).step_by(128).zip(bytes.chunks(128));
        pieces.fold(self, |all, (at, piece)| all.step(Step::PUT, at, piece))
    }
    fn push(self, n: u32) -> Script {
        self.step(Step::PUSH, n, &[])
    }
    /// Sent, and nobody hears of it before the bell rings.
    fn ask(self, n: u32, request: Request) -> Script {
        self.step(Step::WRITE, n, &slot(request)).push(n)
    }
    fn ring(self) -> Script {
        self.step(Step::RING, 0, &[])
    }
    fn wait(self, replies: u32) -> Script {
        self.step(Step::WAIT, replies, &[])
    }
    fn expect(self, n: u32, count: u64, error: Option<HostError>) -> Script {
        let error = error.map_or(0, |why| why as u32);
        let reply = [bytes_of(&count), bytes_of(&error)].concat();
        self.step(Step::EXPECT, n, &reply)
    }
    /// One request, and its answer.
    fn call(self, request: Request, count: u64, error: Option<HostError>) -> Script {
        (self.ask(9, request).ring().wait(1)).expect(9, count, error)
    }
    fn open(self, stream: u32, offer: u32) -> Script {
        let (stream, offer) = (StreamId(stream), Offer(offer));
        self.call(Request::Open { stream, offer }, 0, None)
    }
    /// It says how many requests about the stream went out before it, or the host stops the machine.
    fn close(self, stream: u32) -> Script {
        let stream = StreamId(stream);
        let (after, repeats) = self.asked_about(stream);
        let close = slot(Request::Close { stream, after });
        let mut all = self.step(Step::WRITE, 9, &close);
        if repeats {
            all = all.step(Step::REPEATED, 9, &[])
        }
        all.push(9).ring().wait(1).expect(9, 0, None)
    }
    /// How many requests about this stream it has sent, from its `Open` on. And whether a `REPEAT` has sent more: only `peer`
    /// knows how many those were.
    fn asked_about(&self, about: StreamId) -> (u32, bool) {
        let (mut slots, mut asked, mut repeats) = (vec![None; SLOTS], 0, false);
        for Step { what, n, bytes } in &self.0 {
            let (request, times) = match *what {
                Step::WRITE => {
                    slots[*n as usize] = asked_in(*bytes);
                    continue;
                }
                Step::ALL => {
                    slots.fill(asked_in(*bytes));
                    (slots[0], SLOTS as u32)
                }
                Step::PUSH => (slots.get(*n as usize).copied().flatten(), 1),
                Step::REPEAT => (slots[*n as usize], 0),
                _ => continue,
            };
            match request {
                Some(Request::Open { stream, .. }) if stream == about => {
                    (asked, repeats) = (1, false)
                }
                Some(Request::Send { stream, .. } | Request::Recv { stream, .. })
                    if stream == about =>
                {
                    asked += times;
                    repeats |= *what == Step::REPEAT
                }
                _ => {}
            }
        }
        (asked, repeats)
    }
    fn report(self, job: u32, news: News) -> Script {
        let job = JobId(job);
        self.call(Request::Report { job, news }, 0, None)
    }
    fn loaded(self, job: u32) -> Script {
        self.report(job, News::Loaded)
    }
    fn ended(self, job: u32) -> Script {
        self.report(job, News::Ended(DONE))
    }
    fn end(self) -> LaunchSpec {
        let payload = self.0.iter().flat_map(bytes_of).copied().collect();
        LaunchSpec {
            stdout: PLENTY,
            stderr: PLENTY,
            ..LaunchSpec::new(PERSONALITY, payload)
        }
    }
}
/// More than any script here sends.
const PLENTY: Stdio = Stdio::Captured { most: 1 << 20 };
const DONE: End = End {
    how: How::Exited,
    code: 7,
};
fn script() -> Script {
    Script::default()
}
fn all_of(bytes: impl Into<Vec<u8>>) -> Kept {
    let (bytes, cut) = (bytes.into(), false);
    Kept { bytes, cut }
}
/// The first program of a machine has job 1, and offers 1 and 2.
fn good() -> Script {
    script().loaded(1).ended(1)
}

/// The kernel asks for a program's bytes twice, and gets the rest and the end. The program's number for its input comes before those
/// for its outputs.
#[test]
fn a_program_gets_its_bytes() {
    alone(|| {
        let bytes = b"what the program reads";
        let machine = machine();
        let ring = span(0, 16);
        let recv = |first, room| Request::Recv {
            stream: StreamId(4),
            ring,
            first,
            room,
        };
        let send = |first, all: u64| {
            let stream = StreamId(5);
            slot_after(
                first + all,
                Request::Send {
                    stream,
                    ring,
                    first,
                },
            )
        };
        let all = script().loaded(1).open(4, 1).open(5, 2);
        let mut all = all.call(recv(0, 16), 16, None);
        all = all
            .step(Step::WRITE, 6, &send(0, 16))
            .push(6)
            .ring()
            .wait(1)
            .expect(6, 16, None);
        all = all.call(recv(16, 16), 6, None);
        all = all
            .step(Step::WRITE, 6, &send(16, 6))
            .push(6)
            .ring()
            .wait(1)
            .expect(6, 6, None);
        all = all.call(recv(22, 16), 0, None).call(recv(22, 16), 0, None);
        let spec = LaunchSpec {
            stdin: Stdin::Bytes(bytes.to_vec()),
            ..all.close(4).close(5).ended(1).end()
        };
        let output = machine.run(spec).unwrap().wait_with_output().unwrap();
        assert_eq!(output.stdout, all_of(bytes));
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    })
}
/// The program waits for what is written to its pipe, twice, and then for the end. Once it has let go of its input, nobody can write
/// any more.
#[test]
fn a_program_reads_what_is_written() {
    alone(|| {
        let machine = machine();
        let ring = span(0, 16);
        let stream = StreamId(4);
        let recv = |first| Request::Recv {
            stream,
            ring,
            first,
            room: 16,
        };
        let says = |all: Script, at| all.call(send_all(5, span(at, 1)), 1, None);
        let all = script().loaded(1).open(4, 1).open(5, 2);
        let all = says(all.call(recv(0), 3, None), 0);
        // The next byte lies behind those three.
        let all = says(all.call(recv(3), 1, None), 3);
        let all = all.call(recv(4), 0, None).close(4).close(5).ended(1);
        let mut program = machine
            .run(LaunchSpec {
                stdin: Stdin::Piped,
                stdout: Stdio::Piped,
                ..all.end()
            })
            .unwrap();
        let mut writes = program.take_stdin().expect("nobody has it yet");
        assert!(program.take_stdin().is_none(), "somebody has it");
        let mut reads = program.take_stdout().unwrap();
        let mut one = [0];
        for (word, first) in [(&b"abc"[..], b'a'), (b"d", b'd')] {
            // It has answered before, so it's waiting now, or will be.
            writes.write_all(word).unwrap();
            reads.read_exact(&mut one).unwrap();
            assert_eq!(one, [first]);
        }
        let other = writes.try_clone().unwrap();
        drop(writes);
        assert!(program.loaded().is_ok(), "the other one is still there");
        drop(other);
        assert_eq!(program.wait().unwrap(), DONE);
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    })
}
/// Nobody has taken the program's input. So whoever waits for the program's end ends that first, or both would wait for ever.
#[test]
fn whoever_waits_ends_the_input() {
    alone(|| {
        let machine = machine();
        for (job, wants_output) in [(1, false), (2, true)] {
            let recv = Request::Recv {
                stream: StreamId(4),
                ring: span(0, 16),
                first: 0,
                room: 16,
            };
            // Each has an input and two outputs, and opens only the first.
            let input = 3 * (job - 1) + 1;
            let all = script().loaded(job).open(4, input);
            let all = all.call(recv, 0, None).close(4).ended(job);
            let program = machine
                .run(LaunchSpec {
                    stdin: Stdin::Piped,
                    ..all.end()
                })
                .unwrap();
            let end = if wants_output {
                program.wait_with_output().unwrap().end
            } else {
                program.wait().unwrap()
            };
            assert_eq!(end, DONE);
        }
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    })
}
/// The program never reads, and then the machine is gone. Whoever is still in a write hears of it.
#[test]
fn whoever_writes_hears_of_the_machines_end() {
    alone(|| {
        let machine = machine();
        let all = script().loaded(1).open(4, 1);
        let mut program = machine
            .run(LaunchSpec {
                stdin: Stdin::Piped,
                ..all.end()
            })
            .unwrap();
        program.loaded().unwrap();
        let mut writes = program.take_stdin().unwrap();
        let writer = thread::spawn(move || writes.write_all(&[7; 1 << 20]));
        machine.give_up(ANSWERS.time());
        let why = writer.join().unwrap().expect_err("nobody has read it");
        assert_eq!(why.kind(), io::ErrorKind::BrokenPipe);
    })
}
/// Nobody writes to the program's input. So its first `Recv` stays out, and whatever comes beside that is what no right kernel asks.
#[test]
fn a_wrong_word_about_an_input_stops_the_machine() {
    alone(|| {
        let stream = StreamId(4);
        let recv = Request::Recv {
            stream,
            ring: span(0, 16),
            first: 0,
            room: 16,
        };
        let close = |after| Request::Close { stream, after };
        let waits = || script().loaded(1).open(4, 1).ask(10, recv);
        #[rustfmt::skip]
        let cases = [
            ("asking twice", waits().ask(11, recv), "asks for bytes of stream 4 while it waits for some"),
            ("closing without a word of a `Recv`", waits().ask(11, close(1)), "closes stream 4 after 1 requests, and 2 have come"),
            ("closing with one more than may be out", waits().ask(11, close(4)), "closes stream 4 after 4 requests, and 2 have come"),
        ];
        for (what, wrong, why) in cases {
            let machine = machine();
            // If it goes on, the program ends.
            let wrong = wrong.ring().ended(1);
            let mut program = machine
                .run(LaunchSpec {
                    stdin: Stdin::Piped,
                    ..wrong.end()
                })
                .unwrap();
            let _writes = program.take_stdin().expect("nobody has it yet");
            let over = program.wait();
            let Err(Error::Kernel(wreck)) = over else {
                panic!("{what}: the machine went on: {over:?}")
            };
            assert!(wreck.why.contains(why), "{what}: {wreck}")
        }
    })
}
/// One CPU closes the input, and the `Recv` before that lies in another one's outbox.
#[test]
fn a_close_comes_before_the_recv() {
    alone(|| {
        let machine = machine();
        let stream = StreamId(4);
        let recv = Request::Recv {
            stream,
            ring: span(0, 16),
            first: 0,
            room: 16,
        };
        let close = Request::Close { stream, after: 2 };
        let all = script().loaded(1).open(4, 1).on(1).ask(10, close).ring();
        let all = all.on(0).call(recv, 0, Some(HostError::Closed));
        let all = all.on(1).wait(1).expect(10, 0, None).ended(1);
        let spec = LaunchSpec {
            stdin: Stdin::Bytes(b"nobody gets these".to_vec()),
            ..all.end()
        };
        assert_eq!(machine.run(spec).unwrap().wait().unwrap(), DONE);
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    })
}
/// `peer` stops if a reply comes for a slot that isn't out, comes to the wrong CPU, or never comes. Many
/// slots are out at once, on both CPUs, and between two launches the kernel sleeps until this process wakes
/// it.
#[test]
fn each_slot_is_answered_once() {
    alone(|| {
        const LAUNCHES: u32 = 100;
        const EACH: u32 = 40;
        let machine = machine();
        for job in 1..=LAUNCHES {
            let (out, err) = (2 * job - 1, 2 * job);
            let mut all = script().loaded(job).open(2, out).open(3, err);
            for cpu in [1, 0] {
                all = all.on(cpu);
                let slots = 100 * (cpu + 1)..100 * (cpu + 1) + EACH;
                for n in slots.clone() {
                    all = all.ask(n, send_all(2 + n % 2, span(0, 1 + n)));
                }
                all = all.ring().wait(EACH);
                for n in slots {
                    all = all.expect(n, u64::from(1 + n), None);
                }
            }
            let program = machine.run(all.close(2).close(3).ended(job).end());
            let output = program.unwrap().wait_with_output().unwrap();
            assert_eq!(output.end, DONE);
            let bytes = output.stdout.bytes.len() + output.stderr.bytes.len();
            let wanted: u32 = [100..100 + EACH, 200..200 + EACH]
                .iter()
                .cloned()
                .flatten()
                .sum();
            assert_eq!(bytes, (wanted + 2 * EACH) as usize);
        }
        let counts = machine
            .shutdown_counted(Duration::ZERO, ANSWERS.time())
            .unwrap();
        // Six calls, a burst from each CPU, and the question for the next command. And one more for the
        // first command.
        assert_eq!(counts.doorbells, u64::from(LAUNCHES * (6 + 2 + 1) + 1));
        // Each CPU has halted once, and there was no other reason to leave.
        assert_eq!(counts.exits, counts.doorbells + 2);
    });
}

#[test]
fn a_malformed_slot_stops_the_machine() {
    alone(|| {
        let unknown = {
            let mut bytes = slot(Request::Close {
                stream: StreamId(2),
                after: 1,
            });
            bytes[0] = 99;
            bytes
        };
        let spare = {
            let mut bytes = slot(Request::Report {
                job: JobId(1),
                news: News::Loaded,
            });
            bytes[80] = 1;
            bytes
        };
        let next = |into| Request::NextCommand { into };
        let open = |stream, offer| Request::Open {
            stream: StreamId(stream),
            offer: Offer(offer),
        };
        let report = |job, news| Request::Report {
            job: JobId(job),
            news,
        };
        let recv = |stream| Request::Recv {
            stream: StreamId(stream),
            ring: span(0, 1),
            first: 0,
            room: 1,
        };
        let close = |stream, after| Request::Close {
            stream: StreamId(stream),
            after,
        };
        let last_byte = Gpa(RAM_END - 1);
        let outside = |at, len| send_all(2, Span { at, len });
        let room = span(0, COMMAND_LEN);
        // Its ring has 8 bytes, and the host has taken 5 of the stream.
        let sends_after = |written| {
            let (stream, ring) = (StreamId(2), span(0, 8));
            let send = Request::Send {
                stream,
                ring,
                first: 5,
            };
            let send = slot_after(written, send);
            script().open(2, 1).step(Step::WRITE, 5, &send).push(5)
        };
        #[rustfmt::skip]
        let cases = [
            ("an operation nobody knows", script().step(Step::WRITE, 5, &unknown).push(5), "slot 5, which makes no sense"),
            ("a spare word", script().step(Step::WRITE, 5, &spare).push(5), "slot 5, which makes no sense"),
            ("a slot past the table", script().push(SLOTS as u32), "a slot that isn't there"),
            ("more than there are", script().step(Step::CLAIM, SLOTS as u32 + 1, &[]), "more than there are"),
            ("a slot that is out", script().ask(5, next(room)).push(5), "slot 5, which is out already"),
            ("two commands", script().ask(5, next(room)).ask(6, next(room)), "two commands at once"),
            ("no room for a command", script().ask(5, next(span(0, 39))), "no room for one"),
            ("more bytes than one request may have", script().ask(5, outside(carrick_machine::RAM_BASE, MOST_BYTES + 1)), "slot 5, which makes no sense"),
            ("bytes past the end of RAM", script().ask(5, outside(last_byte, 2)), "outside RAM"),
            ("bytes before RAM", script().ask(5, outside(Gpa(0), 1)), "outside RAM"),
            ("bytes that wrap", script().ask(5, outside(Gpa(u64::MAX), 2)), "outside RAM"),
            ("no room in RAM for a command", script().ask(5, next(Span { at: last_byte, len: 40 })), "outside RAM"),
            ("a stream that is open", script().open(2, 1).ask(5, open(2, 2)), "stream 2, which is open already"),
            ("an offer that was opened", script().open(2, 1).ask(5, open(3, 1)), "opens 1, which nobody offers"),
            ("an offer that was never made", script().ask(5, open(2, 3)), "opens 3, which nobody offers"),
            ("an offer of a program that is over", good().ask(5, open(2, 1)), "opens 1, which nobody offers"),
            ("sending nothing", sends_after(5), "sends no bytes at all"),
            ("sending more than there is room for", sends_after(5 + 9), "a ring of 8 bytes, or more than fits"),
            ("sending what has gone already", sends_after(4), "has less than nothing in a ring of 8 bytes"),
            ("sending to nowhere", script().ask(5, send_all(2, span(0, 1))), "stream 2, which isn't open"),
            ("reading from nowhere", script().ask(5, recv(2)), "stream 2, which isn't open"),
            ("reading an output", script().open(2, 1).ask(5, recv(2)), "stream 2, which is an output"),
            ("closing twice", script().open(2, 1).close(2).ask(5, close(2, 1)), "stream 2, which isn't open"),
            ("closing before all has come", script().open(2, 1).ask(5, close(2, 2)), "closes stream 2 after 2 requests, and 1 have come"),
            ("closing after more than it says", script().open(2, 1).ask(5, close(2, 0)), "closes stream 2 after 0 requests, and 1 have come"),
            ("a program that nobody started", script().ask(5, report(2, News::Loaded)), "job 2, which nobody started"),
            ("an end before the start", script().ask(5, report(1, News::Ended(DONE))), "reports Ended(End { how: Exited, code: 7 }) on job 1, which is Launched"),
            ("two ends", good().ask(5, report(1, News::Ended(DONE))), "reports Ended(End { how: Exited, code: 7 }) on job 1, which is Ended"),
        ];
        for (what, bad, why) in cases {
            for cpu in [0, 1] {
                let machine = machine();
                // If it goes on, then all the way to a good end.
                let bad = script()
                    .on(cpu)
                    .0
                    .into_iter()
                    .chain(bad.0.clone())
                    .collect();
                let bad = Script(bad).ring().wait(1).loaded(1).ended(1);
                let program = machine.run(bad.end()).unwrap();
                let over = program.wait();
                // Two of them come after the program's end.
                let over = over.and_then(|_| machine.run(script().end()).map(|_| DONE));
                let Err(Error::Kernel(wreck)) = over else {
                    panic!("{what}: the machine went on: {over:?}")
                };
                assert!(wreck.why.contains(why), "{what}: {wreck}");
                let cpu = format!("on CPU {cpu} ");
                assert!(wreck.why.contains(&cpu), "{what}: {wreck}");
                assert_eq!(wreck.crashes.len(), 0, "{what}: {wreck}");
                assert_eq!(wreck.registers.len(), 2, "{what}: {wreck}");
            }
        }
    });
}

#[test]
fn captured_bytes_come_out_in_order() {
    alone(|| {
        let text: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let send = |stream, at, len| send_all(stream, span(at, len));
        let mut all = script().put(0, &text).loaded(1).open(2, 1).open(3, 2);
        // Many short ones in one burst, from one CPU and then from the other, and then a long one.
        let mut at = 0;
        for cpu in [1, 0] {
            all = all.on(cpu);
            for n in 0..100 {
                let len = 1 + n % 7;
                all = all.ask(20 + n, send(2 + n % 3 / 2, at, len));
                at += len;
            }
            all = all.ring().wait(100);
        }
        all = all.ask(20, send(2, 0, 100_000)).ask(21, send(3, 1, 5));
        let all = all.ring().wait(2).close(2).close(3).ended(1);

        let machine = machine();
        let output = machine.run(all.end()).unwrap().wait_with_output().unwrap();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let mut at = 0;
        for n in (0..100).chain(0..100) {
            let to = if n % 3 == 2 { &mut stderr } else { &mut stdout };
            let len = 1 + n % 7;
            to.extend_from_slice(&text[at..at + len]);
            at += len;
        }
        stdout.extend_from_slice(&text);
        stderr.extend_from_slice(&text[1..6]);
        assert!(
            output.stdout == all_of(stdout),
            "standard output isn't what was sent"
        );
        assert!(
            output.stderr == all_of(stderr),
            "standard error isn't what was sent"
        );
        assert_eq!(output.end, DONE);
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    });
}

/// Its output has a limit. There the host closes its end, as whoever reads a pipe may, and says so to both
/// sides. All the others go on.
#[test]
fn a_program_that_prints_for_ever() {
    alone(|| {
        const MOST: usize = 10_000;
        let text: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let send = |stream, len| send_all(stream, span(0, len));
        let closed = Some(HostError::Closed);
        let machine = machine();
        let all = script().put(0, &text).loaded(1).open(2, 1).open(3, 2);
        let all = all.step(Step::WRITE, 5, &slot(send(2, 4096)));
        let all = all.step(Step::REPEAT, 5, &[]);
        // The last one that anybody took was only a part, and from then on there is nothing.
        let all = all.expect(5, MOST as u64 % 4096, closed);
        let all = all.call(send(2, 1), 0, closed).call(send(3, 5), 5, None);
        let program = machine.run(LaunchSpec {
            stdout: Stdio::Captured { most: MOST },
            stderr: Stdio::Captured { most: 5 },
            ..all.close(2).close(3).ended(1).end()
        });
        let output = program.unwrap().wait_with_output().unwrap();
        let first: Vec<u8> = text.iter().copied().cycle().take(MOST).collect();
        assert!(output.stdout.bytes == first, "it isn't what came first");
        assert!(output.stdout.cut, "nobody says that it is cut");
        // As much as there may be, and no more.
        assert_eq!(output.stderr, all_of(&text[..5]));
        assert_eq!(output.end, DONE);

        let next = script().loaded(2).open(2, 3).call(send(2, 5), 5, None);
        let program = machine.run(next.close(2).ended(2).end()).unwrap();
        assert_eq!(
            program.wait_with_output().unwrap().stdout,
            all_of(&text[..5])
        );
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    });
}

/// A program can go nowhere, and say so. That is no error of the machine's.
#[test]
fn an_error_of_a_program_is_only_its_own() {
    alone(|| {
        let machine = machine();
        let null = |script: Script| LaunchSpec {
            stdout: Stdio::Null,
            stderr: Stdio::Null,
            ..script.end()
        };
        let not = News::NotStarted(StartError::BadProgram);
        let program = machine.run(null(script().report(1, not))).unwrap();
        for answer in [program.loaded(), program.wait().map(drop)] {
            let why = answer.unwrap_err();
            assert!(
                matches!(why, Error::NotStarted(StartError::BadProgram)),
                "{why}"
            );
        }
        // Whoever offers nothing uses up no number.
        let all = script().loaded(2).open(2, 1).close(2);
        let program = machine.run(all.ended(2).end()).unwrap();
        program.loaded().unwrap();
        assert_eq!(program.wait().unwrap(), DONE);
        assert_eq!(program.wait().unwrap(), DONE);

        // As much as fits, and one byte more.
        let most = COMMAND_LEN as usize - size_of::<carrick_wire::Command>();
        let of_length = |len, script: Script| {
            let mut spec = script.end();
            spec.payload.resize(len, 0);
            spec
        };
        let why = machine.run(of_length(most + 1, script())).err().unwrap();
        assert!(
            matches!(why, Error::TooBig { most: m } if m == most),
            "{why}"
        );
        // The kernel has heard nothing of that one, so this is job 3, with the next offers.
        let all = script().loaded(3).open(2, 3).close(2).ended(3);
        let program = machine.run(of_length(most, all)).unwrap();
        assert_eq!(program.wait().unwrap(), DONE);
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    });
}

/// Each slot that there is, sent by one CPU with one ring.
#[test]
fn a_ring_that_is_full() {
    alone(|| {
        let machine = machine();
        let send = send_all(2, span(0, 1));
        let all = script().loaded(1).open(2, 1).put(0, b"x");
        let all = all.step(Step::ALL, 0, &slot(send)).ring();
        let all = all.wait(SLOTS as u32).close(2).ended(1);
        let output = machine.run(all.end()).unwrap().wait_with_output().unwrap();
        assert_eq!(output.stdout, all_of([b'x'; SLOTS]));
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    });
}
/// One doorbell can't keep a CPU's thread for ever.
#[test]
fn a_kernel_that_never_stops_sending() {
    alone(|| {
        let machine = machine();
        // The answer comes at once, so the slot may be sent again.
        let recv = slot(Request::Recv {
            stream: StreamId(2),
            ring: span(0, 1),
            first: 0,
            room: 1,
        });
        let all = script().open(2, 1).step(Step::WRITE, 5, &recv);
        let all = all.on(1).step(Step::FLOOD, 5, &[]);
        let spec = LaunchSpec {
            stdin: Stdin::Bytes(Vec::new()),
            ..all.end()
        };
        let over = machine.run(spec).unwrap().wait();
        let Err(Error::Kernel(wreck)) = over else {
            panic!("the machine went on: {over:?}")
        };
        assert_eq!(wreck.why, "the kernel on CPU 0 never stops sending");
    });
}

#[test]
fn what_a_machine_starts_with() {
    alone(|| {
        let seed_of = |builder: Builder| {
            let machine = builder.start(LIMIT.time() / 2).unwrap();
            let send = send_all(2, span(0, 32));
            let all = script().step(Step::SEED, 0, &[]).loaded(1).open(2, 1);
            let all = all.call(send, 32, None).close(2).ended(1);
            let output = machine.run(all.end()).unwrap().wait_with_output();
            machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
            output.unwrap().stdout.bytes
        };
        let new = || builder(KERNEL.clone());
        assert_eq!(seed_of(new().seed([7; 32])), [7; 32]);
        let (one, other) = (seed_of(new()), seed_of(new()));
        assert_ne!(one, other);
        assert_ne!(one, [0; 32]);

        // Without a builder, there are two CPUs. A third one's step would stop the kernel.
        let machine =
            Machine::new(System::from_kernel_file(KERNEL.clone()), LIMIT.time() / 2).unwrap();
        let program = machine.run(script().on(1).loaded(1).on(0).ended(1).end());
        assert_eq!(program.unwrap().wait().unwrap(), DONE);
        let program = machine.run(script().on(2).end()).unwrap();
        let Err(Error::Kernel(wreck)) = program.wait() else {
            panic!("it has a third CPU")
        };
        assert!(wreck.to_string().contains("there is no CPU 2"), "{wreck}");
    });
}

/// In the tests above, only CPU 0 ever sleeps until a reply comes. Here it's CPU 1, which asks for the next command.
/// There is none before CPU 0 reports that the last one has ended, and CPU 0 does that once CPU 1 sleeps.
#[test]
fn a_reply_wakes_the_cpu_that_asked() {
    alone(|| {
        const TIMES: u32 = 50;
        let machine = machine();
        let into = span(0, COMMAND_LEN);
        let next = |all: Script| all.on(1).ask(5, Request::NextCommand { into }).ring();
        let mut all = next(script().loaded(1)).wait(1).on(0).loaded(2);
        for job in (2..).map(JobId).take(TIMES as usize) {
            let news = News::Ended(DONE);
            let ended = slot(Request::Report { job, news });
            all = next(all.step(Step::WRITE, 6, &ended));
            all = all.step(Step::SLEEP, 6, &[]).on(0).loaded(job.0 + 1);
        }
        let first = machine.run(all.ended(2 + TIMES).ended(1).end()).unwrap();
        for _ in 0..=TIMES {
            let program = machine.run(script().end()).unwrap();
            assert_eq!(program.wait().unwrap(), DONE);
        }
        assert_eq!(first.wait().unwrap(), DONE);
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    });
}

/// It goes on, and nobody will ever read its output.
#[test]
fn a_program_that_nobody_waits_for() {
    alone(|| {
        let machine = machine();
        let into = span(0, COMMAND_LEN);
        let send = send_all(2, span(0, 5));
        // It goes on when the next command comes.
        let first = script().loaded(1).open(2, 1);
        let first = (first.ask(5, Request::NextCommand { into }).ring()).wait(1);
        let first = first.call(send, 0, Some(HostError::Closed)).close(2);
        let program = machine.run(first.ended(1).loaded(2).ended(2).end());
        drop(program.unwrap());
        let second = machine.run(script().end()).unwrap();
        assert_eq!(second.wait().unwrap(), DONE);
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    });
}

#[test]
fn a_kernel_that_panics_says_why() {
    alone(|| {
        const WHY: &str = "it \u{1b}[31mbroke\nhere";
        let machine = machine();
        let all = script()
            .loaded(1)
            .on(1)
            .step(Step::PANIC, 0, WHY.as_bytes());
        let program = machine.run(all.end()).unwrap();
        let Err(Error::Kernel(wreck)) = program.wait() else {
            panic!("it goes on")
        };
        assert_eq!(wreck.why, "CPU 1 gave up");
        let [crash] = &wreck.crashes[..] else {
            panic!("one CPU: {wreck}")
        };
        assert_eq!((crash.cpu.0, &crash.why[..]), (1, WHY));
        let shown = wreck.to_string();
        assert!(shown.contains(r"it \u{1b}[31mbroke\nhere"), "{shown}");
        assert!(!shown.contains('\u{1b}'), "{shown}");
        assert_eq!(wreck.registers.len(), 2, "{wreck}");

        // Whoever asks from now on hears the same.
        let the_same = |why| {
            let Error::Kernel(again) = why else {
                panic!("{why}")
            };
            assert!(Arc::ptr_eq(&again, &wreck));
        };
        the_same(program.wait_with_output().unwrap_err());
        the_same(machine.run(script().end()).err().unwrap());
        let ShutdownError::Failed(why) = machine
            .shutdown(Duration::ZERO, ANSWERS.time())
            .unwrap_err()
        else {
            panic!("nothing was lent")
        };
        the_same(why);
    });
}

/// Nobody has asked for the first. The second isn't a code that a kernel has.
#[test]
fn a_kernel_that_just_halts_is_an_error() {
    alone(|| {
        for (code, why) in [
            (0, "CPU 0 halted, and nobody had asked for that"),
            (5, "CPU 0 halted with 5"),
        ] {
            let machine = machine();
            let program = machine.run(script().step(Step::HALT, code, &[]).end());
            let Err(Error::Kernel(wreck)) = program.unwrap().wait() else {
                panic!("it goes on")
            };
            assert_eq!(wreck.why, why);
        }
    });
}

/// The adapter refuses to make a CPU that starts with a register nobody knows.
#[test]
fn a_cpu_that_cant_be_made_is_an_error() {
    alone(|| {
        let mut kernel = KERNEL.clone();
        let owner = b"carrick\0";
        let note = kernel.windows(owner.len()).position(|w| w == owner);
        // The last of the twelve registers in the note. Our kernels use fewer.
        let last = note.expect("a note") + owner.len() + 72 + 11 * 16;
        kernel[last..last + 4].copy_from_slice(bytes_of(&0x7777u32));
        for cpus in [1, 4] {
            let why = builder(kernel.clone())
                .cpus(cpus)
                .start(LIMIT.time() / 2)
                .err()
                .unwrap();
            let words = why.to_string();
            assert!(words.contains("couldn't be made"), "{words}");
            assert!(words.contains("sets register 0x7777"), "{words}");
        }
        // And the next machine is a good one.
        machine().shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    });
}

/// The only way to ask for that from outside is a stack that fits nowhere. This process needs threads, so
/// it is another one that has none. It gets its kernel from us, because the compiler needs threads too.
#[cfg(target_os = "linux")]
#[test]
fn a_cpu_without_a_thread_is_an_error() {
    use std::io::{Read, Write, stdin};
    use std::process::{Command, Stdio};
    const NAME: &str = "a_cpu_without_a_thread_is_an_error";
    const NO_THREADS: &str = "RUST_MIN_STACK";
    let none = (1u64 << 50).to_string();
    if std::env::var(NO_THREADS).is_ok_and(|len| len == none) {
        // SAFETY: after so many seconds it ends this process, if nothing else has.
        unsafe { libc::alarm(LIMIT.time().as_secs() as u32) };
        let mut kernel = Vec::new();
        stdin().read_to_end(&mut kernel).unwrap();
        let why = builder(kernel)
            .cpus(4)
            .start(LIMIT.time() / 2)
            .err()
            .unwrap();
        assert!(matches!(why, Error::Host(_)), "{why}");
        let words = why.to_string();
        assert!(words.contains("CPU 0 couldn't be made"), "{words}");
        nothing_is_left("without a thread");
        return;
    }
    // Before the other one's time begins.
    let kernel = LazyLock::force(&KERNEL);
    let mut child = Command::new(std::env::current_exe().unwrap());
    child.args(["--exact", NAME, "--nocapture"]);
    child.env(NO_THREADS, none).stdin(Stdio::piped());
    child.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = child.spawn().unwrap();
    child.stdin.take().unwrap().write_all(kernel).unwrap();
    let child = child.wait_with_output().unwrap();
    let words = String::from_utf8_lossy(&child.stdout);
    let good = child.status.success() && words.contains("1 passed");
    assert!(good, "{child:?}");
}

#[test]
fn what_no_machine_can_be() {
    alone(|| {
        let start = |change: fn(Builder) -> Builder| {
            change(builder(KERNEL.clone())).start(LIMIT.time() / 2)
        };
        for (what, start) in [
            ("no CPU", start(|b| b.cpus(0))),
            ("too many CPUs", start(|b| b.cpus(65))),
            ("no memory", start(|b| b.memory(0))),
            ("an odd amount of memory", start(|b| b.memory(RAM + 4096))),
        ] {
            match start.err() {
                Some(Error::Host(why)) => {
                    assert_eq!(why.kind(), std::io::ErrorKind::InvalidInput);
                    let words = why.to_string();
                    assert!(
                        words.starts_with("a machine can't have "),
                        "{what}: {words}"
                    );
                }
                other => panic!("{what}: {other:?}"),
            }
        }
        let small = start(|b| b.memory(2 << 20)).err();
        let small = small.expect("no kernel fits in there");
        let words = small.to_string();
        let Error::TooLittleMemory { least } = small else {
            panic!("{words}")
        };
        assert_eq!(
            words,
            format!("this machine needs at least {least} bytes of memory")
        );
        let text = builder(b"not a kernel".to_vec())
            .start(LIMIT.time() / 2)
            .err();
        assert!(matches!(text, Some(Error::BadKernel(_))), "{text:?}");
    });
}

/// What this process still has of a machine. On a Mac the next machine couldn't start.
#[cfg(target_os = "linux")]
fn nothing_is_left(what: &str) {
    let open = std::fs::read_dir("/proc/self/fd").unwrap();
    let open = open.filter_map(|file| std::fs::read_link(file.unwrap().path()).ok());
    let left: Vec<_> = (open.filter(|to| to.to_string_lossy().contains("kvm"))).collect();
    assert!(left.is_empty(), "{what}: still open: {left:?}");
}
#[cfg(target_os = "macos")]
fn nothing_is_left(what: &str) {
    drop(builder(KERNEL.clone()).start(LIMIT.time() / 2).expect(what));
}

/// Each CPU's thread has the machine open for as long as it runs.
#[test]
fn shutdown_joins_every_thread() {
    alone(|| {
        for round in 0..30 {
            let first = builder(KERNEL.clone())
                .cpus(4)
                .start(LIMIT.time() / 2)
                .unwrap();
            let program = first.run(good().end()).unwrap();
            assert_eq!(program.wait().unwrap(), DONE);
            let clone = first.clone();
            first.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
            nothing_is_left("after shutdown");
            // Others hear that it has stopped, and what has happened stays true.
            assert!(matches!(clone.run(good().end()), Err(Error::Stopped)));
            assert_eq!(program.wait().unwrap(), DONE);
            let again = clone.shutdown(Duration::ZERO, ANSWERS.time()).unwrap_err();
            assert!(
                matches!(again, ShutdownError::Failed(Error::Stopped)),
                "{again}"
            );

            // Without a word, in the middle of a program.
            let machine = machine();
            let program = machine.run(script().loaded(1).end()).unwrap();
            if round % 2 == 0 {
                program.loaded().unwrap();
            }
            drop(machine);
            nothing_is_left("after the last clone went");
            assert!(matches!(program.wait(), Err(Error::Stopped)));
        }
    });
}

/// An embedder's clock is asked for as long as the machine runs, and by nobody after that.
#[test]
fn nobody_asks_for_the_time_after_the_end() {
    alone(|| {
        let mine = Arc::new(());
        let its = mine.clone();
        let builder = builder(KERNEL.clone()).wall_clock(move || {
            assert!(Arc::strong_count(&its) > 1, "the test has it too");
            SystemTime::now()
        });
        let machine = builder.start(LIMIT.time() / 2).unwrap();
        assert_eq!(Arc::strong_count(&mine), 2, "the machine has the clock");
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
        let has = Arc::strong_count(&mine);
        assert_eq!(has, 1, "a thread still has the embedder's clock");
    })
}

#[test]
fn a_program_may_go_on_for_a_while() {
    alone(|| {
        // This one never ends.
        let first = machine();
        let program = first.run(script().loaded(1).end()).unwrap();
        program.loaded().unwrap();
        let (grace, start) = (Duration::from_millis(200), Instant::now());
        first.shutdown(grace, ANSWERS.time()).unwrap();
        assert!(
            start.elapsed() >= grace,
            "it had only {:?}",
            start.elapsed()
        );
        assert!(matches!(program.wait(), Err(Error::Stopped)));
        // And this one has ended, so nobody waits for it.
        let second = machine();
        let program = second.run(good().end()).unwrap();
        program.wait().unwrap();
        second.shutdown(LIMIT.time() * 100, ANSWERS.time()).unwrap();
    });
}

/// The first CPU leaves two answers in its ring, and a request that the host hears nothing of. The other one computes for ever. It
/// said that the program has loaded only after that, so all of it is there once we hear so.
#[test]
fn whoever_gives_up_hears_what_nobody_took() {
    alone(|| {
        let machine = machine();
        let (stream, offer) = (StreamId(2), Offer(1));
        let asks = script()
            .ask(5, Request::Open { stream, offer })
            .ask(6, send_all(2, span(0, 1)))
            .ring()
            .step(Step::LATE, 2, &[])
            .ask(7, send_all(2, span(0, 1)));
        let all = asks.on(1).loaded(1).step(Step::LATE, 99, &[]);
        let program = machine.run(all.end()).unwrap();
        program.loaded().unwrap();
        let says = machine.give_up(ANSWERS.time()).to_string();
        for part in [
            "cpu 0: 1 requests that we haven't taken, 2 answers that it hasn't taken",
            "cpu 1: 0 requests that we haven't taken, ",
            "stream 2 of program 1, to memory: open, and 0 pieces are being written",
            "output 2 of program 1, to memory: the kernel hasn't opened it",
            "the kernel doesn't ask for the next command",
        ] {
            assert!(says.contains(part), "nobody says {part:?}: {says}");
        }
    });
}

/// The same for inputs. The kernel hasn't opened the first one. Nobody writes to the second one, and the kernel says that a third
/// request about it is still to come.
#[test]
fn whoever_gives_up_hears_how_an_input_stands() {
    alone(|| {
        let stream = StreamId(4);
        let recv = Request::Recv {
            stream,
            ring: span(0, 16),
            first: 0,
            room: 16,
        };
        let close = Request::Close { stream, after: 3 };
        let asks = script().open(4, 1).ask(10, recv).ask(11, close);
        for (script, part) in [
            (
                script(),
                "input 1 of program 1, from a pipe: the kernel hasn't opened it",
            ),
            (
                asks.ring(),
                "stream 4 of program 1, from a pipe: open, and the kernel waits for bytes, \
                 and the kernel wants to close it after 3 requests, of which 2 have come",
            ),
        ] {
            let machine = machine();
            let program = machine.run(LaunchSpec {
                stdin: Stdin::Piped,
                ..script.loaded(1).end()
            });
            let program = program.unwrap();
            program.loaded().unwrap();
            let says = machine.give_up(ANSWERS.time()).to_string();
            assert!(says.contains(part), "nobody says {part:?}: {says}")
        }
    });
}

/// The kernel has a program, and never asks for a command again. It sleeps for good, or it computes and looks at nothing else. The stop
/// comes back all the same, and so does everybody else who waits. All hear the same.
#[test]
fn a_stop_ends_a_kernel_that_never_answers() {
    // Every CPU has to be back in this time too, once it's called. That takes far less than a millisecond, and nobody wants to depend on it.
    const WITHIN: HangLimit = HangLimit::secs(2);
    alone(|| {
        for (does, script) in [
            ("sleeps", script().loaded(1).wait(1)),
            ("computes", script().loaded(1).step(Step::LATE, 99, &[])),
        ] {
            eprintln!("a kernel that {does}:");
            let machine = machine();
            let program = machine.run(script.end()).unwrap();
            program.loaded().unwrap();
            let waits = thread::spawn(move || program.wait().unwrap_err());
            let other = machine.clone();
            let runs = thread::spawn(move || other.run(good().end()).err().unwrap());
            let start = Instant::now();
            let why = machine.shutdown(Duration::ZERO, WITHIN.time()).unwrap_err();
            assert!(start.elapsed() >= WITHIN.time(), "{:?}", start.elapsed());
            nothing_is_left("after a stop without the kernel");
            let ShutdownError::Failed(why) = why else {
                panic!("{why}")
            };
            // One that starts a program after the stop has begun hears of that.
            let runs = Some(runs.join().unwrap()).filter(|why| !matches!(why, Error::Stopped));
            for why in [why, waits.join().unwrap()].into_iter().chain(runs) {
                let Error::Kernel(wreck) = &why else {
                    panic!("{why}")
                };
                let words = format!("the kernel didn't answer within {:?}", WITHIN.time());
                assert_eq!(wreck.why, words);
                assert_eq!(wreck.registers.len(), 2, "{wreck}");
                assert!(wreck.left_behind.is_empty(), "{wreck}");
                assert!(wreck.stood.is_some(), "nobody says how it stood");
            }
        }
    });
}

/// The kernel has a program, and never asks for another. So nobody ever gets an answer.
#[test]
fn giving_up_ends_every_wait() {
    alone(|| {
        for round in 0..20 {
            let machine = machine();
            let program = machine.run(script().loaded(1).wait(1).end()).unwrap();
            program.loaded().unwrap();
            let other = machine.clone();
            let runs = thread::spawn(move || other.run(good().end()).err().unwrap());
            let waits = thread::spawn(move || program.wait().unwrap_err());
            let other = machine.clone();
            let stops =
                thread::spawn(
                    move || match other.shutdown(Duration::ZERO, ANSWERS.time()) {
                        Err(ShutdownError::Failed(why)) => why,
                        other => panic!("it stopped: {other:?}"),
                    },
                );
            // Some of them wait already, and some come later. On a busy host, a yield could take far longer.
            let start = Instant::now();
            while start.elapsed() < Duration::from_micros(20) * round {
                std::hint::spin_loop();
            }
            let own = machine.give_up(ANSWERS.time());
            nothing_is_left("after giving up");
            let [runs, waits, stops] = [runs, waits, stops].map(|other| other.join().unwrap());
            // Unless that came after the one that shuts the machine down.
            let runs = Some(runs).filter(|why| !matches!(why, Error::Stopped));
            for why in [own, waits, stops].into_iter().chain(runs) {
                let Error::Kernel(wreck) = &why else {
                    panic!("{why}")
                };
                assert_eq!(wreck.why, "the embedder has given up on it");
                assert_eq!(wreck.registers.len(), 2, "{wreck}");
            }
        }
    });
}

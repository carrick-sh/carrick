//! Output that leaves through a pipe.
use super::*;
pub use carrick_wire::HaltCode;
use std::io::Read;

pub const CLOSED: Option<HostError> = Some(HostError::Closed);

pub fn piped(script: Script) -> LaunchSpec {
    LaunchSpec {
        stdout: Stdio::Piped,
        stderr: Stdio::Piped,
        ..script.end()
    }
}
pub fn send(stream: u32, len: u32) -> Request {
    send_all(stream, span(0, len))
}
/// The kernel asks for its next command in the middle of a script. Its place is behind all that is sent here.
pub fn next_command() -> Request {
    let into = span(MUCH, 4096);
    Request::NextCommand { into }
}
/// More than any pipe holds.
pub const MUCH: u32 = 1_000_000;
impl Script {
    /// Fills the pipe behind this stream. The kernel hears that not everything went.
    fn fill(self, stream: u32) -> Script {
        self.ask(20, send(stream, MUCH)).ring().wait(1)
    }
    /// The kernel hears that it should end a program. Nothing else comes until it asks again, which is to say that
    /// it has done it.
    pub fn killed(self) -> Script {
        self.ask(10, next_command()).ring().wait(1)
    }
    /// The kernel has asked for its next command, and says that program 1 has ended. If the embedder waits only for that
    /// and then stops the machine, the two answers come in any order.
    pub fn ended_and_stopped(self) -> Script {
        let (job, news) = (JobId(1), News::Ended(DONE));
        let all = self.ask(9, Request::Report { job, news }).ring().wait(2);
        all.expect(9, 0, None)
            .step(Step::HALT, HaltCode::DONE.0, &[])
    }
}
/// What the embedder starts in the middle of a script. The script speaks for it too.
pub fn second() -> LaunchSpec {
    piped(script())
}

/// Two programs have a pipe each, and nobody reads the first one.
#[test]
fn a_full_pipe_stops_one_program() {
    alone(|| {
        let all = script().put(0, b"hello").loaded(1).open(2, 1).fill(2);
        let all = all.ask(21, send(2, 5)).ring();
        let all = all.ask(10, next_command()).ring().wait(1);
        // Each call waits for one answer, and the full pipe has none.
        let all = all.loaded(2).open(3, 3).open(4, 4);
        let all = all.call(send(3, 5), 5, None).call(send(4, 4), 4, None);
        // Whoever waits for its end then reads the full pipe, so from here on the two answers come in any order.
        let (job, news) = (JobId(2), News::Ended(DONE));
        let all = all.close(3).close(4).ask(9, Request::Report { job, news });
        let all = (all.ring().wait(2).expect(9, 0, None)).expect(21, 5, None);
        let all = all.close(2).ended(1);

        let machine = machine();
        let mut first = machine.run(piped(all)).unwrap();
        let mut other = machine.run(second()).unwrap();
        let (mut text, mut errors) = (String::new(), String::new());
        let stdout = other.take_stdout().unwrap();
        { stdout }.read_to_string(&mut text).unwrap();
        let stderr = other.take_stderr().unwrap();
        { stderr }.read_to_string(&mut errors).unwrap();
        assert_eq!((&text[..], &errors[..]), ("hello", "hell"));
        assert_eq!(other.wait().unwrap(), DONE);
        assert!(other.take_stdout().is_none(), "somebody has it already");

        let mut all = Vec::new();
        let stdout = first.take_stdout().unwrap();
        { stdout }.read_to_end(&mut all).unwrap();
        assert!(all.len() < MUCH as usize, "a pipe that holds everything");
        assert!(all.ends_with(b"hello"), "the last bytes are missing");
        assert_eq!(first.wait().unwrap(), DONE);
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    });
}

/// It hears of that at its next word, and the machine goes on.
#[test]
fn a_reader_that_goes_is_an_error_of_that_program() {
    alone(|| {
        let all = script().loaded(1).open(2, 1).open(3, 2);
        let all = all.ask(10, next_command()).ring().wait(1);
        let all = all.call(send(2, 5), 0, CLOSED).call(send(3, 5), 5, None);
        let all = all.close(2).close(3).loaded(2).ended(2).ended(1);
        let machine = machine();
        let mut first = machine.run(piped(all)).unwrap();
        drop(first.take_stdout().unwrap());
        assert_eq!(machine.run(second()).unwrap().wait().unwrap(), DONE);
        assert_eq!(first.wait().unwrap(), DONE);
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    });
}

/// More than fits into either pipe, one after the other. Whoever read only one of them would wait for ever.
///
/// Each piece goes as a whole or not at all, because it has less than `PIPE_BUF` bytes. That is 512 on a Mac, and nowhere
/// less. Of a longer one a pipe that is nearly full takes a part, and the kernel hears how much. That's no mistake: it
/// sends the rest again. But this script has no answer for it, and how much it is depends on who reads how fast.
#[test]
fn whoever_waits_for_the_output_gets_all_of_it() {
    alone(|| {
        const PIECE: u32 = 500;
        let speaks = || script().put(0, b"it says").loaded(1).open(2, 1).open(3, 2);
        let much = |all: Script, stream| {
            let all = all.step(Step::WRITE, 20, &slot(send(stream, PIECE)));
            (0..400).fold(all, |all, _| {
                all.push(20).ring().wait(1).expect(20, PIECE.into(), None)
            })
        };
        let all = much(much(speaks(), 2), 3).close(2).close(3).ended(1);
        let machine = machine();
        let output = machine.run(piped(all)).unwrap().wait_with_output().unwrap();
        assert_eq!(output.end, DONE);
        for Kept { bytes, cut } in [output.stdout, output.stderr] {
            assert_eq!((bytes.len(), cut), (200_000, false));
            let mut pieces = bytes.chunks(PIECE as usize);
            assert!(pieces.all(|piece| piece.starts_with(b"it says")));
        }
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    });
}

/// What the program has started still has its output, and writes for ever. Nobody waits for that, and it hears that
/// nobody reads any more.
#[test]
fn whoever_waits_for_the_output_waits_only_for_the_program() {
    alone(|| {
        let all = script().put(0, b"hello").loaded(1).open(2, 1);
        let all = all.call(send(2, 5), 5, None).ended(1);
        let all = all.step(Step::WRITE, 5, &slot(send(2, 1000)));
        let all = all.step(Step::REPEAT, 5, &[]).expect(5, 0, CLOSED);
        let machine = machine();
        let program = machine.run(piped(all.close(2))).unwrap();
        let output = program.wait_with_output().unwrap();
        assert!(output.stdout.bytes.starts_with(b"hello"), "{output:?}");
        assert_eq!(output.end, DONE);
        let next = machine.run(script().loaded(2).ended(2).end()).unwrap();
        assert_eq!(next.wait().unwrap(), DONE);
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    });
}

/// The machine stops while a pipe is full, and what doesn't fit is lost. Whoever reads the rest hears of that.
#[test]
fn a_stop_cuts_no_output_in_silence() {
    alone(|| {
        let all = script().loaded(1).open(2, 1).open(3, 2).fill(2);
        let all = all.call(send(3, 5), 5, None).ask(21, send(2, 5)).ring();
        let all = all.killed().ask(10, next_command()).ring().wait(2);
        let all = all.expect(21, 0, CLOSED).ended(1);
        let all = all.step(Step::HALT, HaltCode::DONE.0, &[]);
        let machine = builder(KERNEL.clone())
            .cpus(1)
            .start(LIMIT.time() / 2)
            .unwrap();
        let program = machine.run(piped(all)).unwrap();
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
        let output = program.wait_with_output().unwrap();
        assert!(output.stdout.cut, "nobody says that it is cut");
        assert_eq!(output.stderr, all_of([0; 5]));
        assert_eq!(output.end, DONE);
    });
}

/// The kernel ends its programs only once the host has all that they wrote. What is in the pipe stays there. If the
/// program is over already, what it has started writes.
#[test]
fn a_stop_waits_for_no_reader() {
    alone(|| {
        for is_over in [false, true] {
            let all = script().loaded(1).open(2, 1);
            let all = if is_over { all.ended(1) } else { all };
            let all = all.fill(2).ask(21, send(2, 5)).ring();
            let all = if is_over { all } else { all.killed() };
            // The command to stop, and the answer to the last bytes.
            let all = all.ask(10, next_command()).ring().wait(2);
            let all = all.expect(21, 0, CLOSED);
            let all = all.step(Step::HALT, HaltCode::DONE.0, &[]);
            let machine = builder(KERNEL.clone())
                .cpus(1)
                .start(LIMIT.time() / 2)
                .unwrap();
            let mut program = machine.run(piped(all)).unwrap();
            machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
            let mut all = Vec::new();
            let stdout = program.take_stdout().unwrap();
            { stdout }.read_to_end(&mut all).unwrap();
            assert!(!all.is_empty(), "what was written is gone");
        }
    });
}
/// The program has written more than its pipe holds, and is killed. Its end needs no reader, and whoever reads after
/// that hears that something is missing, even with the pipe in their own hands.
#[test]
fn a_kill_waits_for_no_reader() {
    alone(|| {
        for taken in [false, true] {
            let all = script().loaded(1).open(2, 1).fill(2);
            let all = all.ask(21, send(2, 5)).ring().killed();
            // The kernel says that it has done it, and only then the bytes have their answer.
            let all = all.ask(10, next_command()).ring().wait(1);
            let all = all.expect(21, 0, CLOSED).close(2).ended_and_stopped();
            let machine = builder(KERNEL.clone())
                .cpus(1)
                .start(LIMIT.time() / 2)
                .unwrap();
            let mut program = machine.run(piped(all)).unwrap();
            let reader = taken.then(|| program.take_stdout().unwrap());
            program.kill(ANSWERS.time()).unwrap();
            assert_eq!(program.wait().unwrap(), DONE);
            let Kept { mut bytes, cut } = program.wait_with_output().unwrap().stdout;
            if let Some(mut reader) = reader {
                assert_eq!(reader.read_to_end(&mut bytes).unwrap(), bytes.len());
            }
            assert!(!bytes.is_empty(), "what was written is gone");
            assert!(cut, "nobody says that it is cut");
            machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
        }
    });
}

/// The kernel has two programs, and doesn't ask for a command. Whoever kills the first one hears that it takes too long, and nothing else
/// happens: the second one still gets its byte, and ends. Then the kernel asks, and hears of the kill.
#[test]
fn a_kill_comes_back_from_a_kernel_that_never_answers() {
    alone(|| {
        let recv = Request::Recv {
            stream: StreamId(4),
            ring: span(0, 16),
            first: 0,
            room: 16,
        };
        let all = script().loaded(1).ask(10, next_command()).ring().wait(1);
        // The input of the second program comes after two outputs of the first one.
        let all = all.loaded(2).open(4, 3).call(recv, 1, None);
        let all = all.close(4).ended(2);
        // The kill, and the question after it. That one stays without an answer.
        let all = all.killed().ask(10, next_command()).ring().ended(1);

        let machine = machine();
        let first = machine.run(all.wait(1).end()).unwrap();
        let mut second = machine
            .run(LaunchSpec {
                stdin: Stdin::Piped,
                ..second()
            })
            .unwrap();
        second.loaded().unwrap();
        for _ in 0..2 {
            let (within, start) = (Duration::from_millis(100), Instant::now());
            let why = first.kill(within).unwrap_err();
            assert!(matches!(why, Error::NoAnswer), "{why}");
            assert!(start.elapsed() >= within, "{:?}", start.elapsed());
        }
        assert!(machine.over_by_now().is_none(), "the kill has ended it");
        second.take_stdin().unwrap().write_all(b"x").unwrap();
        assert_eq!(second.wait().unwrap(), DONE);
        first.kill(ANSWERS.time()).unwrap();
        assert_eq!(first.wait().unwrap(), DONE);
    });
}

/// The kernel opens it only once it knows that it should stop.
#[test]
fn a_stop_waits_for_nobody_who_reads_later() {
    alone(|| {
        let all = script().loaded(1).killed();
        let all = all.ask(10, next_command()).ring().wait(1);
        let all = all.open(2, 1).fill(2).call(send(2, 5), 0, CLOSED);
        let all = all.step(Step::HALT, HaltCode::DONE.0, &[]);
        let machine = builder(KERNEL.clone())
            .cpus(1)
            .start(LIMIT.time() / 2)
            .unwrap();
        let program = machine.run(piped(all)).unwrap();
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
        drop(program);
    });
}

/// Without a word, in the middle of a program. Whoever reads finds the end, and doesn't wait for ever.
#[test]
fn a_reader_hears_that_the_machine_has_gone() {
    alone(|| {
        for breaks in [false, true] {
            let all = script().loaded(1).open(2, 1).call(send(2, 5), 5, None);
            let all = match breaks {
                true => all.step(Step::PANIC, 0, b"it broke"),
                false => all.wait(1),
            };
            let machine = machine();
            let mut program = machine.run(piped(all)).unwrap();
            let mut stdout = program.take_stdout().unwrap();
            stdout.read_exact(&mut [0; 5]).unwrap();
            let kept = breaks.then(|| machine.clone());
            drop(machine);
            assert_eq!(stdout.read_to_end(&mut Vec::new()).unwrap(), 0);
            program.wait().unwrap_err();
            drop(kept);
        }
    });
}

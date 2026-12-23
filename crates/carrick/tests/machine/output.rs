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
    let (stream, from) = (StreamId(stream), span(0, len));
    Request::Send { stream, from }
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
        machine.shutdown(Duration::ZERO).unwrap();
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
        machine.shutdown(Duration::ZERO).unwrap();
    });
}

/// More than fits into either pipe, one after the other. Whoever read only one of them would wait for ever.
#[test]
fn whoever_waits_for_the_output_gets_all_of_it() {
    alone(|| {
        let speaks = || script().put(0, b"it says").loaded(1).open(2, 1).open(3, 2);
        let much = |all: Script, stream| {
            let all = all.step(Step::WRITE, 20, &slot(send(stream, 1000)));
            (0..200).fold(all, |all, _| {
                all.push(20).ring().wait(1).expect(20, 1000, None)
            })
        };
        let all = much(much(speaks(), 2), 3).close(2).close(3).ended(1);
        let machine = machine();
        let output = machine.run(piped(all)).unwrap().wait_with_output().unwrap();
        assert_eq!(output.end, DONE);
        for Kept { bytes, cut } in [output.stdout, output.stderr] {
            assert_eq!((bytes.len(), cut), (200_000, false));
            assert!(bytes.chunks(1000).all(|part| part.starts_with(b"it says")));
        }
        machine.shutdown(Duration::ZERO).unwrap();
    });
}

/// The kernel reports a program only once the host has all that it wrote. What is in the pipe stays there, and what its
/// children write after that waits for the reader as before.
#[test]
fn kill_then_wait_with_unread_output() {
    alone(|| {
        let all = script().put(0, b"hello").loaded(1).open(2, 1).fill(2);
        let all = all.ask(21, send(2, 5)).ring();
        // The command to kill it. It's done once we ask for another, and then come the last bytes back.
        let all = all.ask(10, next_command()).ring().wait(1);
        let all = all.ask(10, next_command()).ring().wait(1);
        let all = all.expect(21, 0, CLOSED);
        // A child has something to say, and the pipe is still full. Whoever hears of the end launches another.
        let (job, news) = (JobId(1), News::Ended(DONE));
        let all = all
            .ask(9, Request::Report { job, news })
            .ask(22, send(2, 5));
        let all = all.ring().wait(2).expect(9, 0, None).loaded(2);
        // Whoever waits for the second program then reads the pipe. So these two answers come in any order.
        let (job, news) = (JobId(2), News::Ended(DONE));
        let all = all.ask(9, Request::Report { job, news }).ring().wait(2);
        let all = all.expect(9, 0, None).expect(22, 5, None).close(2);

        let machine = machine();
        let mut killed = machine.run(piped(all)).unwrap();
        killed.kill().unwrap();
        assert_eq!(killed.wait().unwrap(), DONE);
        assert_eq!(machine.run(second()).unwrap().wait().unwrap(), DONE);
        let mut all = Vec::new();
        let stdout = killed.take_stdout().unwrap();
        { stdout }.read_to_end(&mut all).unwrap();
        assert!(all.len() > 5, "what was written is gone");
        assert!(all.ends_with(b"hello"), "the child's bytes are gone");
        machine.shutdown(Duration::ZERO).unwrap();
    });
}

/// The kernel ends its programs only once the host has all that they wrote. What is in the pipe stays there.
#[test]
fn a_stop_waits_for_no_reader() {
    alone(|| {
        let all = script().loaded(1).open(2, 1).fill(2);
        let all = all.ask(21, send(2, 5)).ring();
        // The command to stop, and the answer to the last bytes.
        let all = all.ask(10, next_command()).ring().wait(2);
        let all = all.expect(21, 0, CLOSED);
        let all = all.step(Step::HALT, HaltCode::DONE.0, &[]);
        let machine = builder(KERNEL.clone()).cpus(1).start(LIMIT).unwrap();
        let mut program = machine.run(piped(all)).unwrap();
        machine.shutdown(Duration::ZERO).unwrap();
        let mut all = Vec::new();
        let stdout = program.take_stdout().unwrap();
        { stdout }.read_to_end(&mut all).unwrap();
        assert!(!all.is_empty(), "what was written is gone");
    });
}

/// The kernel opens it only once it knows that it should stop.
#[test]
fn a_stop_waits_for_nobody_who_reads_later() {
    alone(|| {
        let all = script().loaded(1);
        let all = all.ask(10, next_command()).ring().wait(1);
        let all = all.open(2, 1).fill(2).call(send(2, 5), 0, CLOSED);
        let all = all.step(Step::HALT, HaltCode::DONE.0, &[]);
        let machine = builder(KERNEL.clone()).cpus(1).start(LIMIT).unwrap();
        let program = machine.run(piped(all)).unwrap();
        machine.shutdown(Duration::ZERO).unwrap();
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

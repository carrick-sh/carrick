//! The one thread that belongs to no program. It takes the embedder's commands.
#![deny(clippy::todo)]
#![expect(
    clippy::disallowed_types,
    reason = "the host writes the buffer, and has stopped before anybody reads it"
)]
use crate::{
    Ask, FlowWant, Kernel, Launch, OutWant, Process, Stream, Way,
    drain::drain_quietly,
    job::{Job, Stdio, report},
};
use carrick_arch::PAGE;
use carrick_mem::{Bytes, ImageBytes, Ref, Sys, TakeError};
use carrick_sync::{At, Current, Gate, ObjectL, State, Top, Until};
use carrick_wire::{
    Command, Doing, Gpa, JobId, MOST_BYTES, News, Offer, PersonalityName, Racy, Span, StartError,
    ThreadsWord, Verb, bytes_of, check, index, low_half, must, stumbling, wrong,
};
use core::{ptr::NonNull, sync::atomic::AtomicU64};

/// For a command and its payload. It's as much as one request may name, and a program with a C library needs about
/// 440 KB of that.
pub const ROOM: usize = index(MOST_BYTES as u64);

/// It never waits for a file or a program, so a stuck load can still be killed. It ends when the embedder
/// wants the machine to stop. The machine is over once every program is, and each job has been reported.
pub(crate) fn control<S: Sys>(
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    kernel: &'static Kernel<S>,
) {
    let requests = kernel.requests;
    let room = if wrong!(OnlyShortCommands) {
        64 << 10
    } else {
        ROOM
    };
    let words = S::memory().keep_zeroed(at, room / size_of::<AtomicU64>());
    let words = must(words.ok(), "no memory for the first command");
    let (buffer, into) = shared::<S>(words);
    kernel.has_the_rests(at);
    requests.ask_for_command(at, into);
    let mut forgotten = None;
    loop {
        S::is_about(Doing::Command);
        let len = wait(at, me, &requests.commands, ());
        if let Some(job) = forgotten.take() {
            Job::kill(at, kernel, job)
        }
        let (verb, command, payload) = read(at, &buffer, len);
        if verb == Verb::Stop {
            kernel.end_all(at);
            // Whoever still leaves may leave something for that thread.
            let have_left = kernel.waits_for_the_last(at, me);
            return kernel.rests.is_over(at, have_left);
        }
        if verb == Verb::Kill {
            // Before the next question: that tells the host that it's done.
            if wrong!(AsksBeforeTheKill) {
                forgotten = Some(command.job)
            } else {
                Job::kill(at, kernel, command.job)
            }
        }
        if verb == Verb::Interrupt {
            Job::ask(at, kernel, command.job, Ask::Interrupt)
        }
        if verb == Verb::Finish {
            let what = if wrong!(ToFinishIsAnInterrupt) {
                Ask::Interrupt
            } else {
                Ask::Finish
            };
            Job::ask(at, kernel, command.job, what)
        }
        if verb == Verb::WallClock {
            kernel.wall_changed(at)
        }
        // We have a copy of all that this one says, so the next one may come.
        let late = verb == Verb::Launch && wrong!(AsksOnlyAfter);
        if !late {
            requests.ask_for_command(at, into)
        }
        if verb == Verb::Launch {
            if let Some(test) = stumbling() {
                test.launches()
            }
            launch(at, me, kernel, &command, payload)
        }
        if late {
            requests.ask_for_command(at, into)
        }
    }
}
/// The same bytes, for us and for the host.
fn shared<S: Sys>(words: &'static [AtomicU64]) -> (Racy<'static>, Span) {
    // So they begin with a page, and not somewhere in it.
    const { check(ROOM > PAGE, "a command's buffer has pages of its own") };
    let first = NonNull::from(words).cast::<u8>();
    let len = size_of_val(words);
    let frame = S::memory().frames.frame_at(first);
    let span = Span {
        at: frame.start(),
        len: low_half(len as u64),
    };
    // SAFETY: they stay for ever, and they're atomics.
    (unsafe { Racy::new(first, len) }, span)
}
/// Nobody kills the control thread, and it sets no deadline.
fn wait<S: Sys, T: State>(
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    gate: &Gate<T, ObjectL, S>,
    want: T::Want,
) -> T::Got {
    let got = gate.wait(at, me, want, Until::default());
    must(got.ok(), "something ended a wait of the control thread")
}

/// Only a broken host sends one, and then nothing that it says is worth anything.
const SENSELESS: &str = "the host sent a command that makes no sense";

/// The verb, the command, and what came with it.
///
/// Bare: a count of bytes, as the host has sent it.
fn read<S: Sys>(
    at: &mut At<'_, Top>,
    buffer: &Racy<'_>,
    len: u64,
) -> (Verb, Command, Result<Bytes<S>, TakeError>) {
    let command: Command = must(buffer.read(0), "there's room for a command");
    let verb = must(Verb::numbered(command.verb), SENSELESS);
    let payload = buffer.part(size_of::<Command>(), index(command.payload.into()));
    let payload = must(payload, SENSELESS);
    check(
        len == (size_of::<Command>() + payload.len()) as u64 || wrong!(AnotherLengthPasses),
        SENSELESS,
    );
    check(command._spare == 0 || wrong!(TheSpareWordPasses), SENSELESS);
    // Each says only what it needs.
    let job = match verb {
        Verb::Launch => return (verb, command, Bytes::copy(at, &payload)),
        Verb::Kill | Verb::Interrupt | Verb::Finish => command.job.0,
        Verb::Stop | Verb::WallClock => 0,
    };
    let needed = Command {
        verb: command.verb,
        job: JobId(job),
        personality: PersonalityName::of(b""),
        stdio: [Offer::NONE; 3],
        payload: 0,
        image: 0,
        image_len: 0,
        most_threads: ThreadsWord::NO_LIMIT,
        _spare: 0,
    };
    let says_more = bytes_of(&command) != bytes_of(&needed);
    check(!says_more || wrong!(SaysTooMuchAndPasses), SENSELESS);
    (verb, command, Bytes::new(at, &[]))
}

fn launch<S: Sys>(
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    kernel: &'static Kernel<S>,
    command: &Command,
    payload: Result<Bytes<S>, TakeError>,
) {
    // First, or there might be a program that nobody follows.
    let Ok(job) = Job::new(at, kernel, command.job) else {
        // Nobody else can say so. Free the payload before reporting so an immediate retry sees it back.
        drop(payload);
        drain_quietly::<S>(&mut at.lend());
        let news = News::NotStarted(StartError::NoMemory);
        let slot = wait(at, me, &kernel.requests.reports, news);
        return report::<S, _>(at, command.job, slot);
    };
    let mut stdio = [None, None, None];
    let started = try_to_launch(at, kernel, command, payload, &mut stdio);
    if let Ok(process) = &started
        && wrong!(AsksOnlyAfter)
    {
        let loaded = process.loaded(at, me, Until::default());
        check(loaded.is_ok(), "nobody kills the control thread");
    }
    if wrong!(WaitsForTheOpens) {
        for stream in stdio.iter().flatten() {
            wait(
                at,
                me,
                &stream.channel().gate,
                FlowWant::Out(OutWant::Taken(0)),
            );
        }
    }
    Job::follow(&job, at, stdio, started)
}
/// What it has opened, it leaves in `stdio`.
fn try_to_launch<S: Sys>(
    at: &mut At<'_, Top>,
    kernel: &'static Kernel<S>,
    command: &Command,
    payload: Result<Bytes<S>, TakeError>,
    stdio: &mut Stdio<S>,
) -> Result<Ref<Process<S>>, StartError> {
    let image = match (command.image, command.image_len) {
        (0, 0) => None,
        (first, len) => {
            // SAFETY: the host maps an image before it sends a command that names it.
            let image = unsafe { ImageBytes::new::<S>(Gpa(first), len) };
            Some(must(image, SENSELESS))
        }
    };
    let payload = payload?.share(at)?;
    open(at, kernel, command.stdio, stdio)?;
    let what = Launch {
        payload,
        stdio: stdio.clone(),
        image,
        most_threads: if wrong!(TheLimitIsForgotten) {
            None
        } else {
            command.most_threads.limit()
        },
    };
    kernel.launch(at, command.personality, what)
}
/// The same offer twice is one stream, so what goes to both keeps its order.
fn open<S: Sys>(
    at: &mut At<'_, Top>,
    kernel: &'static Kernel<S>,
    offers: [Offer; 3],
    stdio: &mut Stdio<S>,
) -> Result<(), TakeError> {
    let ways = [Way::In, Way::Out, Way::Out];
    for (n, (offer, way)) in offers.into_iter().zip(ways).enumerate() {
        if offer == Offer::NONE {
            continue;
        }
        let same = offers.iter().position(|other| *other == offer);
        let same = same.and_then(|n| stdio.get(n)?.clone());
        let same = same.filter(|_| !wrong!(SameOfferOpensTwice));
        let stream = match same {
            Some(stream) => stream,
            None => Stream::open(at, kernel, offer, way)?,
        };
        if let Some(place) = stdio.get_mut(n) {
            *place = Some(stream)
        }
    }
    Ok(())
}

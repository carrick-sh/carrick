//! The one thread that belongs to no program. It takes the embedder's commands.
#![deny(clippy::todo)]
#![expect(
    clippy::disallowed_types,
    reason = "the host writes the buffer, and has stopped before anybody reads it"
)]
use crate::{
    Kernel, Launch, OutWant, Requests, Stream,
    job::{Job, report},
};
use carrick_arch::PAGE;
use carrick_mem::{Bytes, NoMemory, Ref, Sys};
use carrick_sync::{At, Current, Gate, ObjectL, State, Top, Until};
use carrick_wire::{
    Command, JobId, News, Offer, PersonalityName, Racy, Span, StartError, Verb, bytes_of, check,
    index, low_half, must, wrong,
};
use core::{ptr::NonNull, sync::atomic::AtomicU64};

/// For a command and its payload.
pub(crate) const ROOM: usize = 64 << 10;

/// It never waits for a file or a program, so a stuck load can still be killed. It ends when the embedder
/// wants the machine to stop.
#[expect(clippy::todo, reason = "1.3c: kills")]
pub(crate) fn control<S: Sys>(
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    kernel: &'static Kernel<S>,
) {
    let requests = kernel.requests;
    let words = S::memory().keep_zeroed(at, ROOM / size_of::<AtomicU64>());
    let words = must(words.ok(), "no memory for the first command");
    let (buffer, into) = shared::<S>(words);
    requests.ask_for_command(at, into);
    loop {
        let len = wait(at, me, &requests.commands, ());
        let (verb, command, payload) = read(at, &buffer, len);
        if verb == Verb::Stop {
            return;
        }
        // We have a copy of all that this one says, so the next one may come.
        requests.ask_for_command(at, into);
        if verb == Verb::Kill {
            todo!("1.3c: kills")
        }
        launch(at, me, kernel, &command, payload)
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

/// Only a broken host sends what makes no sense, and then nothing that it says is worth anything.
fn read<S: Sys>(
    at: &mut At<'_, Top>,
    buffer: &Racy<'_>,
    len: u64,
) -> (Verb, Command, Result<Bytes<S>, NoMemory>) {
    const SENSELESS: &str = "the host sent a command that makes no sense";
    let command: Command = must(buffer.read(0), "there's room for a command");
    let verb = must(Verb::numbered(command.verb), SENSELESS);
    let payload = buffer.part(size_of::<Command>(), index(command.payload.into()));
    let payload = must(payload, SENSELESS);
    check(
        len == (size_of::<Command>() + payload.len()) as u64,
        SENSELESS,
    );
    // Each says only what it needs.
    let job = match verb {
        Verb::Launch => return (verb, command, Bytes::copy(at, &payload)),
        Verb::Kill => command.job.0,
        Verb::Stop => 0,
    };
    let needed = Command {
        verb: command.verb,
        job: JobId(job),
        personality: PersonalityName::of(b""),
        stdio: [Offer::NONE; 3],
        payload: 0,
    };
    check(bytes_of(&command) == bytes_of(&needed), SENSELESS);
    (verb, command, Bytes::new(at, &[]))
}

fn launch<S: Sys>(
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    kernel: &'static Kernel<S>,
    command: &Command,
    payload: Result<Bytes<S>, NoMemory>,
) {
    let mut stdio = [None, None, None];
    let Err(why) = try_to_launch(at, kernel, command, payload, &mut stdio) else {
        return;
    };
    // The host forgets the offers of a job that is over. So none of them may still be on its way.
    for stream in stdio.iter().flatten() {
        if !wrong!(FailsBeforeTheOpens) {
            wait(at, me, &stream.channel().out, OutWant::Taken(0));
        }
    }
    let slot = wait(at, me, &kernel.requests.reports, News::NotStarted(why));
    report::<S, _>(at, command.job, slot)
}
/// What it has opened, it leaves in `stdio`.
fn try_to_launch<S: Sys>(
    at: &mut At<'_, Top>,
    kernel: &'static Kernel<S>,
    command: &Command,
    payload: Result<Bytes<S>, NoMemory>,
    stdio: &mut Stdio<S>,
) -> Result<(), StartError> {
    let payload = payload?;
    open(at, kernel.requests, command.stdio, stdio)?;
    let what = Launch {
        personality: command.personality,
        payload,
        stdio: stdio.clone(),
    };
    Job::launch(at, kernel, command.job, what)
}
type Stdio<S> = [Option<Ref<Stream<S>>>; 3];
/// The same offer twice is one stream, so what goes to both keeps its order.
fn open<S: Sys>(
    at: &mut At<'_, Top>,
    requests: &'static Requests<S>,
    offers: [Offer; 3],
    stdio: &mut Stdio<S>,
) -> Result<(), NoMemory> {
    for (n, offer) in offers.into_iter().enumerate() {
        if offer == Offer::NONE {
            continue;
        }
        let same = offers.iter().position(|other| *other == offer);
        let same = same.and_then(|n| stdio.get(n)?.clone());
        let stream = match same {
            Some(stream) => stream,
            None => Stream::open(at, requests, offer)?,
        };
        if let Some(place) = stdio.get_mut(n) {
            *place = Some(stream)
        }
    }
    Ok(())
}

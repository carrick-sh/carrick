//! What the embedder asks of the kernel, and what the kernel tells it. Only the layout is here: the
//! kernel's control thread and the host library each write one side of it.
//!
//! The control thread keeps one [`NextCommand`](crate::Request::NextCommand) out, with a buffer. The
//! host answers it with a [`Command`] at the start of that buffer, and its payload right after. What
//! became of a job goes the other way, in a [`Report`](crate::Request::Report).
use crate::{End, How, PersonalityName, StartError, laid_out, low_half, numbered, record};
use core::{mem::offset_of, num::NonZeroU32};

record! {
    /// A program that the host started. The host picks the number, and never uses one twice. It is all
    /// that the host knows about the program (OWNER).
    pub struct JobId(pub u32);
}

record! {
    /// A stream that the host holds ready for a program it starts. The kernel gives it a
    /// [`StreamId`](crate::StreamId) when it opens it.
    pub struct Offer(pub u32);
}
impl Offer {
    /// The host holds nothing ready. For an output that means that nobody wants it, and not that there is none:
    /// the kernel takes all that the program writes there, and never goes to the host with it.
    pub const NONE: Offer = Offer(0);
}

numbered! {
    /// What a [`Command`] wants.
    pub enum Verb {
        /// Start a program. [`News::Loaded`] or [`News::NotStarted`] says how it went.
        Launch = 1,
        /// End the job's program, whatever it is doing. One that has ended already is no mistake. Once the kernel
        /// asks for its next command, that's done: whatever the host does then, it can't end by itself any more.
        Kill = 2,
        /// End every program. When all have been reported, halt with
        /// [`HaltCode::DONE`](crate::HaltCode::DONE).
        Stop = 3,
        /// The host has moved the wall clock ahead; wake sleepers waiting on a wall-clock time.
        WallClock = 4,
        /// The embedder would like the job's program to stop what it is doing, as with Ctrl-C. The program decides. Like a kill, it's
        /// done once the kernel asks for its next command.
        Interrupt = 5,
        /// The same, and it should end.
        Finish = 6,
    }
}

/// So many threads and processes may a container have together, and never none at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MostThreads(NonZeroU32);
impl MostThreads {
    /// Bare: a count of both.
    pub const fn of(many: NonZeroU32) -> MostThreads {
        MostThreads(many)
    }
    /// Bare: a count of both.
    pub const fn count(self) -> u32 {
        self.0.get()
    }
}
record! {
    /// [`MostThreads`] on its way to the kernel. 0 is no limit.
    pub struct ThreadsWord(u32);
}
impl ThreadsWord {
    pub const NO_LIMIT: ThreadsWord = ThreadsWord(0);
    pub fn limit(self) -> Option<MostThreads> {
        NonZeroU32::new(self.0).map(MostThreads)
    }
}
impl From<Option<MostThreads>> for ThreadsWord {
    fn from(most: Option<MostThreads>) -> ThreadsWord {
        most.map_or(Self::NO_LIMIT, |most| ThreadsWord(most.count()))
    }
}

record! {
    /// The start of the buffer. Everything after `job` is for a launch, and zero otherwise. `Stop` has
    /// no job either.
    ///
    /// The host mustn't send what doesn't fit into the buffer: it tells the embedder instead.
    pub struct Command {
        /// A [`Verb`].
        pub verb: u32,
        pub job: JobId,
        pub personality: PersonalityName,
        /// Standard input, output and error. The same number twice is one stream, so that what goes to
        /// both keeps its order.
        pub stdio: [Offer; 3],
        /// How many bytes follow. Only the personality reads them.
        pub payload: u32,
        /// Where the job's image is in the guest's memory, and how long it is. Both are 0 if it has none. It's there
        /// before the host sends this, and stays for as long as the machine.
        pub image: u64,
        pub image_len: u64,
        pub most_threads: ThreadsWord,
        /// Always 0.
        pub _spare: u32,
    }
}
const _: () = {
    laid_out(size_of::<Command>() == 64 && crate::PROTOCOL == 16);
    laid_out(offset_of!(Command, verb) == 0 && offset_of!(Command, job) == 4);
    laid_out(offset_of!(Command, personality) == 8);
    laid_out(offset_of!(Command, stdio) == 24 && offset_of!(Command, payload) == 36);
    laid_out(offset_of!(Command, image) == 40 && offset_of!(Command, image_len) == 48);
    laid_out(offset_of!(Command, most_threads) == 56);
};

/// What became of a job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum News {
    /// It has loaded, and runs from now on.
    Loaded,
    /// It never ran, and nothing more will be said of it.
    NotStarted(StartError),
    /// It has ended, and the host has taken all its output.
    Ended(End),
}
const LOADED: u32 = 1;
const NOT_STARTED: u32 = 2;
const ENDED: u32 = 3;
impl News {
    /// As it lies in a slot, right after the job. What it doesn't use is 0.
    pub(crate) fn words(self) -> [u64; 3] {
        let [kind, why, code] = match self {
            News::Loaded => [LOADED, 0, 0],
            News::NotStarted(why) => [NOT_STARTED, why as u32, 0],
            News::Ended(End { how, code }) => [ENDED, how as u32, code],
        };
        [kind.into(), why.into(), code.into()]
    }
    /// The news that these words look like. Whoever asks writes them again, and compares.
    pub(crate) fn like(words: [u64; 3]) -> Option<News> {
        let [kind, why, code] = words.map(low_half);
        Some(match kind {
            LOADED => News::Loaded,
            NOT_STARTED => News::NotStarted(StartError::numbered(why)?),
            ENDED => {
                let how = How::numbered(why)?;
                match how {
                    How::Exited | How::Faulted => {}
                    // Somebody else ended it, so it has no code of its own.
                    How::Killed | How::OutOfMemory if code == 0 => {}
                    How::Killed | How::OutOfMemory => return None,
                }
                News::Ended(End { how, code })
            }
            _ => return None,
        })
    }
}

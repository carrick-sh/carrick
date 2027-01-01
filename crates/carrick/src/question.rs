//! The kernel asks for its next command, and gets one. What we may do after that depends on what it has heard, so
//! the answer is a value of its own:
//!
//! ```text
//! Question --kill--> Answer, and Killing --the next question--> Ended: this program
//!     |-----ask---> Answer, and Asking --the next question---> the program knows, and decides
//!     \-----stop--> Answer --it has gone out------------------> Ended: all that still run
//!              every CPU has left, or never comes back -------> Ended: all
//! ```
//! **Nobody lets go of a program's pipes without an [`Ended`].** Otherwise the program might hear that nobody
//! reads any more before the kernel ends it, and go by itself.
use crate::{
    Ask,
    link::{GuestBuf, ReplyTo},
};
use carrick_wire::{Command, JobId, Offer, PersonalityName, Reply, ThreadsWord, Verb, bytes_of};

pub(crate) struct Question {
    into: GuestBuf,
    reply: ReplyTo,
    /// How many the kernel has asked, with this one.
    number: u64,
}
impl Question {
    /// Gives the reply back if there is no room for a command.
    pub fn new(into: GuestBuf, reply: ReplyTo, number: u64) -> Result<Question, ReplyTo> {
        if (into.len() as usize) < size_of::<Command>() {
            return Err(reply);
        }
        Ok(Question {
            into,
            reply,
            number,
        })
    }
    /// For a payload.
    pub fn room(&self) -> usize {
        (self.into.len() as usize).saturating_sub(size_of::<Command>())
    }
    /// Whoever calls it has seen that there is room.
    pub fn launch(self, command: &Command, payload: &[u8]) {
        if let Some(count) = self.into.fill([bytes_of(command), payload]) {
            self.reply.send(Reply { count, error: None });
        }
    }
    pub fn kill(self, job: JobId) -> (Killing, Answer) {
        let question = self.number;
        (Killing { job, question }, self.about(Verb::Kill, job))
    }
    /// The program may do what it likes with that, so nothing is over yet.
    pub fn ask(self, job: JobId, what: Ask) -> (Asking, Answer) {
        let verb = match what {
            Ask::Interrupt => Verb::Interrupt,
            Ask::Finish => Verb::Finish,
        };
        let question = self.number;
        (
            Asking {
                job,
                what,
                question,
            },
            self.about(verb, job),
        )
    }
    /// The last that the kernel hears. It says nothing any more when it has ended a program, so whoever wants to
    /// know has killed that one before.
    pub fn stop(self) -> Answer {
        self.about(Verb::Stop, JobId(0))
    }
    /// Tells the kernel that the host has moved the wall clock ahead.
    pub fn wall_clock(self) -> Answer {
        self.about(Verb::WallClock, JobId(0))
    }
    fn about(self, verb: Verb, job: JobId) -> Answer {
        Answer {
            question: self,
            verb,
            job,
        }
    }
}
/// What the kernel is about to hear. The board decides on it under its lock, and it goes out after that.
#[must_use = "the kernel waits for it"]
pub(crate) struct Answer {
    question: Question,
    verb: Verb,
    job: JobId,
}
impl Answer {
    /// After a `Stop`, all that still run are as good as over.
    pub fn goes(self) -> Option<Ended> {
        let Answer {
            question,
            verb,
            job,
        } = self;
        let command = Command {
            verb: verb as u32,
            job,
            personality: PersonalityName::of(b""),
            stdio: [Offer::NONE; 3],
            payload: 0,
            image: 0,
            image_len: 0,
            most_threads: ThreadsWord::NO_LIMIT,
            _spare: 0,
        };
        question.launch(&command, &[]);
        matches!(verb, Verb::Stop).then_some(Ended(None))
    }
}
/// The kernel has heard it. It asks for the next command once it has done it.
pub(crate) struct Killing {
    job: JobId,
    question: u64,
}
impl Killing {
    pub fn job(&self) -> JobId {
        self.job
    }
    /// `asked`: how many questions there have been by now.
    pub fn done(&self, asked: u64) -> Option<Ended> {
        (asked != self.question).then_some(Ended(Some(self.job)))
    }
}
/// The same for a program that is only asked. By then it knows.
pub(crate) struct Asking {
    pub job: JobId,
    pub what: Ask,
    question: u64,
}
impl Asking {
    /// `asked`: how many questions there have been by now.
    pub fn done(&self, asked: u64) -> bool {
        asked != self.question
    }
}
/// The kernel has ended this program, or it is about to end whatever still runs. None is all of them.
///
/// After a kill that has been done, or once every CPU has left or hangs in the host with a kick waiting, they never run again. After [`Question::stop`] that
/// goes only for those that were killed before, which are all that the host knows. What such a program has started may
/// go on for a moment, and hear that nobody reads any more. Nobody is told how that one ends.
pub(crate) struct Ended(Option<JobId>);
impl Ended {
    /// Only for whoever has seen every CPU leave, stands on the last one's thread, or has kicked them all and waits no longer: such a CPU
    /// never goes back to the guest. No type checks that.
    pub fn with_the_machine() -> Ended {
        Ended(None)
    }
    pub fn has(&self, job: JobId) -> bool {
        self.0.is_none_or(|only| only == job)
    }
}

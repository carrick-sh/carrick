//! The kernel asks for its next command, and gets one. What we may do after that depends on what it has heard, so
//! the answer is a value of its own:
//!
//! ```text
//! Question --kill--> Killing --the next question--> Ended: this program
//!     |-----ask---> Heard ---the next question--> the program knows, and decides
//!     \-----stop--------------------------------> Ended: all that still run
//!              every CPU has left --------------> Ended: all
//! ```
//! **Nobody lets go of a program's pipes without an [`Ended`].** Otherwise the program might hear that nobody
//! reads any more before the kernel ends it, and go by itself.
use crate::{
    Ask,
    link::{GuestBuf, ReplyTo},
};
use carrick_wire::{Command, JobId, Offer, PersonalityName, Reply, Verb, bytes_of, wrong};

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
    pub fn kill(self, job: JobId) -> Killing {
        Killing {
            job,
            heard: self.tells(Verb::Kill, job),
        }
    }
    /// The program may do what it likes with that, so nothing is over yet.
    pub fn ask(self, job: JobId, what: Ask) -> Heard {
        let verb = match what {
            Ask::Interrupt => Verb::Interrupt,
            Ask::Finish => Verb::Finish,
        };
        self.tells(verb, job)
    }
    fn tells(self, verb: Verb, job: JobId) -> Heard {
        let question = self.number;
        self.about(verb, job);
        Heard { question }
    }
    /// The last that the kernel hears. It says nothing any more when it has ended a program, so whoever wants to
    /// know has killed that one before.
    pub fn stop(self) -> Ended {
        self.about(Verb::Stop, JobId(0));
        Ended(None)
    }
    /// Tells the kernel that the host has moved the wall clock ahead.
    pub fn wall_clock(self) {
        self.about(Verb::WallClock, JobId(0))
    }
    fn about(self, verb: Verb, job: JobId) {
        let command = Command {
            verb: verb as u32,
            job,
            personality: PersonalityName::of(b""),
            stdio: [Offer::NONE; 3],
            payload: 0,
            image: 0,
            image_len: 0,
        };
        self.launch(&command, &[])
    }
}
/// The kernel has heard it. It asks for the next command once it has done it.
pub(crate) struct Heard {
    question: u64,
}
impl Heard {
    /// `asked`: how many questions there have been by now.
    pub fn done(&self, asked: u64) -> Option<()> {
        (asked != self.question).then_some(())
    }
}
/// The same for a kill.
pub(crate) struct Killing {
    job: JobId,
    heard: Heard,
}
impl Killing {
    /// `asked`: how many questions there have been by now.
    pub fn done(&self, asked: u64) -> Option<Ended> {
        let done = self.heard.done(asked).is_some() || wrong!(KillReturnsTooEarly);
        done.then_some(Ended(Some(self.job)))
    }
}
/// The kernel has ended this program, or it is about to end whatever still runs. None is all of them.
///
/// After a kill that has been done, or once every CPU has left, they never run again. After [`Question::stop`] that
/// goes only for those that were killed before, which are all that the host knows. What such a program has started may
/// go on for a moment, and hear that nobody reads any more. Nobody is told how that one ends.
pub(crate) struct Ended(Option<JobId>);
impl Ended {
    /// Only for whoever has seen every CPU leave, or stands on the last one's thread. No type checks that.
    pub fn with_the_machine() -> Ended {
        Ended(None)
    }
    pub fn has(&self, job: JobId) -> bool {
        self.0.is_none_or(|only| only == job)
    }
}

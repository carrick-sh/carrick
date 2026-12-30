//! One look at one CPU from outside: where it is just now, or why it didn't say. For whoever samples where the kernel's time goes (#5429).
//!
//! Nobody but a CPU's own thread can read its registers, and only while the CPU is out of the guest. So a look has two halves:
//!
//! 1. Whoever samples [asks](LooksAtCpus::ask). That leaves a question for the CPU and makes it come out. It never waits.
//! 2. The CPU's own thread finds the question, [answers](LooksAtCpus::answer) it, and goes back in. Nobody else on this machine is held up.
//!
//! **Each question ends in exactly one [`CpuLook`]**, whatever happens: an answer, or the reason why there is none. So what is lost can be
//! counted. A CPU has at most one question. If the next one comes and it hasn't answered yet, the old one was too late.
//!
//! A backend brings two things: how it makes a CPU [come out](LooksAtCpus::come_out), and in its [`Cpu::run`](crate::Cpu::run) the call of
//! [`LooksAtCpus::answer`]. The rest is the same for all.
use crate::{Backend, CpuCount, CpuError, CpuId, Ticks};
use carrick_wire::wrong;
use std::{
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

/// An address as the kernel sees it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelVa(pub u64);
impl fmt::Debug for KernelVa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KernelVa({:#x})", self.0)
    }
}

/// A register by the number that the unwind tables have for it.
///
/// - x86-64 (System V ABI, "DWARF Register Number Mapping"): rax 0, rdx 1, rcx 2, rbx 3, rsi 4, rdi 5, rbp 6, rsp 7, r8 to r15 are 8 to 15.
/// - arm64 (Arm's "DWARF for the Arm 64-bit Architecture"): x0 to x30 are 0 to 30, and the stack pointer is 31.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TableRegister(pub u16);
/// What a CPU, or a thread that is on none, has in its registers. Whoever reads a stack begins with this.
///
/// It has only what somebody has said. A register that nobody knows is no 0.
///
/// **They may be a program's.** Right behind a trap, and just before the way back, the CPU runs the kernel's code and still has every number of the
/// program, but for the program counter. So nobody shows a value from here to people: printing this says only which registers are known. And whoever
/// follows a stack takes no caller from the kernel's entry code. Only the kernel's own file says where that is.
#[derive(Clone, PartialEq, Eq)]
pub struct Registers {
    /// The next instruction.
    pub pc: KernelVa,
    known: [Option<RegisterWord>; Registers::ALL],
}
/// Bare: whatever a register had.
type RegisterWord = u64;
impl fmt::Debug for Registers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut all = f.debug_struct("Registers");
        all.field("pc", &self.pc);
        if wrong!(PrintingShowsAProgramsNumbers) {
            return all.field("known", &self.known).finish();
        }
        let known = (0u16..).zip(&self.known);
        let known = known.filter_map(|(which, value)| value.map(|_| which));
        all.field("known", &known.collect::<Vec<_>>()).finish()
    }
}
impl Registers {
    /// As many numbers as any of our CPUs has.
    const ALL: usize = 32;
    pub fn at(pc: KernelVa) -> Registers {
        Registers {
            pc,
            known: [None; Registers::ALL],
        }
    }
    /// For a backend: give it the stack pointer that the CPU **uses** just now. An arm64 has one for each level.
    ///
    /// A number that no CPU of ours has is ignored.
    ///
    /// Bare: whatever the register has.
    pub fn set(&mut self, TableRegister(which): TableRegister, value: u64) {
        if let Some(there) = self.known.get_mut(usize::from(which)) {
            *there = Some(value)
        }
    }
    /// Nobody knows any more what it had.
    pub fn forget(&mut self, TableRegister(which): TableRegister) {
        if let Some(there) = self.known.get_mut(usize::from(which)) {
            *there = None
        }
    }
    /// Bare: whatever the register had.
    pub fn get(&self, TableRegister(which): TableRegister) -> Option<u64> {
        *self.known.get(usize::from(which))?
    }
}

/// Where a CPU was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    /// It had nothing to do, and waited for an interrupt. KVM knows that. A backend that can't tell says [`InTheKernel`](Seen::InTheKernel), and
    /// whoever reads the registers sees it: on a Mac such a CPU stands right behind the kernel's `wfi`.
    Idle,
    /// In a program. Nobody looks where. The CPU's level says so, and never an address: a program can jump to any.
    InAProgram,
    InTheKernel(Box<Registers>),
}
/// Why nobody saw where it was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Missed {
    /// It hadn't answered when it was asked again, or when the looks ended.
    Late,
    /// No thread runs this CPU: it hasn't begun, or it's gone.
    NotRunning,
    /// The host didn't tell its registers. In its own words.
    Refused(String),
}
/// What became of one question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpuLook {
    pub cpu: CpuId,
    /// When it was asked. All CPUs that one [round](LooksAtCpus::ask) asked have the same.
    pub asked: Ticks,
    /// When it stood there. That may be much later than `asked`, because a CPU that is out of the guest for something else answers only on its way
    /// back. So two CPUs of one round weren't there at one moment. `None` if it never answered.
    pub answered: Option<Ticks>,
    pub saw: Result<Seen, Missed>,
}
/// Whoever wants to know. It has to be quick, and must not ask anything itself. Somebody waits for it each time:
///
/// - an answer comes on the CPU's own thread, and that CPU stands still meanwhile. So does a stop of the machine, if it comes then.
/// - a question without an answer ends on the thread of whoever asks or stops asking, by [`Ended`].
/// - one that is still open when the machine goes ends on the thread that lets go of the machine last.
pub trait Sees: Send + Sync {
    fn saw(&self, look: CpuLook);
}

#[derive(Clone)]
struct Question {
    asked: Ticks,
    to: Arc<dyn Sees>,
}
impl Question {
    fn ends(self, cpu: CpuId, answered: Option<Ticks>, saw: Result<Seen, Missed>) {
        let asked = self.asked;
        self.to.saw(CpuLook {
            cpu,
            asked,
            answered,
            saw,
        })
    }
}
/// Questions that nobody will answer any more. Whoever asked hears of each when this goes, and not before. So whoever has it lets go of its locks
/// first: a [`Sees`] that takes its time holds up nobody else then.
#[must_use = "whoever asked hears of these as soon as it goes, so let go of your locks first"]
#[derive(Default)]
pub struct Ended(Vec<(CpuId, Question, Missed)>);
impl Ended {
    fn add(&mut self, cpu: CpuId, question: Option<Question>, why: Missed) {
        self.0.extend(question.map(|question| (cpu, question, why)));
        if wrong!(WhoeverAskedHearsAtOnce) {
            self.tell()
        }
    }
    fn tell(&mut self) {
        for (cpu, question, why) in self.0.drain(..) {
            question.ends(cpu, None, Err(why))
        }
    }
}
impl Drop for Ended {
    fn drop(&mut self) {
        self.tell()
    }
}
/// The questions of one machine, one place for each CPU. A backend has one of these.
pub struct Lookout(Vec<Mutex<Option<Question>>>);
impl Lookout {
    pub fn new(cpus: CpuCount) -> Lookout {
        Lookout((0..cpus.get()).map(|_| Mutex::default()).collect())
    }
    fn place(&self, CpuId(cpu): CpuId) -> Option<MutexGuard<'_, Option<Question>>> {
        let place = self.0.get(carrick_wire::index(cpu.into()))?;
        Some(place.lock().unwrap_or_else(PoisonError::into_inner))
    }
    fn answer(
        &self,
        cpu: CpuId,
        now: impl FnOnce() -> Ticks,
        see: impl FnOnce() -> Result<Seen, CpuError>,
    ) {
        // Whoever has taken the question answers it, so nobody else calls it late.
        let question = self.place(cpu).and_then(|mut place| place.take());
        if let Some(question) = question {
            let now = if wrong!(AnAnswerHasNoTimeOfItsOwn) {
                question.asked
            } else {
                now()
            };
            let saw = see().map_err(|CpuError(why)| Missed::Refused(why.to_string()));
            question.ends(cpu, Some(now), saw)
        }
    }
    /// Nobody looks any more. A question that is still open was too late.
    pub fn close(&self) -> Ended {
        let mut ended = Ended::default();
        for cpu in (0..).map(CpuId).take(self.0.len()) {
            self.gives_up(cpu, Missed::Late, &mut ended)
        }
        ended
    }
    fn gives_up(&self, cpu: CpuId, why: Missed, ended: &mut Ended) {
        let question = self.place(cpu).and_then(|mut place| {
            if wrong!(ItsQuestionStaysInItsPlace) {
                return place.clone();
            }
            place.take()
        });
        ended.add(cpu, question, why)
    }
    fn put(&self, cpu: CpuId, question: Question, ended: &mut Ended) {
        let Some(mut place) = self.place(cpu) else {
            return ended.add(cpu, Some(question), Missed::NotRunning);
        };
        let old = if wrong!(ALateAnswerCounts) {
            // It's called late, and stays there all the same.
            let old = place.clone();
            place.get_or_insert(question);
            old
        } else {
            place.replace(question)
        };
        drop(place);
        ended.add(cpu, old, Missed::Late)
    }
}
/// A CPU that has stopped for good still listens until all others have. It can be asked, and never answers. So the machine's end is the end of its
/// question too.
impl Drop for Lookout {
    fn drop(&mut self) {
        if !wrong!(AQuestionGoesWithItsMachine) {
            drop(self.close())
        }
    }
}
/// A backend whose CPUs can be looked at while they run.
pub trait LooksAtCpus: Backend {
    fn lookout(&self) -> &Lookout;
    /// Makes this CPU come out of the guest, wherever it is, and wants nothing else of it: it goes on by itself. It's no
    /// [`kick`](Backend::kick), and `run` doesn't return for it. If the CPU isn't in the guest just now, it comes out as soon as it goes in.
    /// [`Kick::only_interrupt`](crate::Kick::only_interrupt) is made for this.
    ///
    /// `false` if no thread runs this CPU.
    fn come_out(&self, cpu: CpuId) -> bool;

    /// One round: asks each of these CPUs where it is, and doesn't wait for the answers. `to` hears of each exactly once. Of those that won't answer,
    /// it hears when [`Ended`] goes.
    ///
    /// Only for CPUs that the machine has. And only one may ask at a time: a CPU has room for one question, so whoever comes second makes the
    /// first one's late.
    fn ask(&self, cpus: impl IntoIterator<Item = CpuId>, to: &Arc<dyn Sees>) -> Ended {
        let (round, lookout) = (self.now(), self.lookout());
        let mut ended = Ended::default();
        for cpu in cpus {
            let asked = if wrong!(EachCpuHasARoundOfItsOwn) {
                self.now()
            } else {
                round
            };
            let to = to.clone();
            lookout.put(cpu, Question { asked, to }, &mut ended);
            if !self.come_out(cpu) {
                lookout.gives_up(cpu, Missed::NotRunning, &mut ended)
            }
        }
        if wrong!(AskingTellsSomebody) {
            ended.tell()
        }
        ended
    }
    /// For the backend itself, on this CPU's own thread, whenever the CPU has come out and nobody knows for what. Without a question it does
    /// nothing, and never calls `see`.
    fn answer(&self, cpu: CpuId, see: impl FnOnce() -> Result<Seen, CpuError>) {
        self.lookout().answer(cpu, || self.now(), see)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Heard(Mutex<Vec<CpuLook>>);
    impl Sees for Heard {
        fn saw(&self, look: CpuLook) {
            self.0.lock().unwrap().push(look)
        }
    }
    fn two() -> (Lookout, Arc<Heard>, impl Fn(u64) -> Question) {
        let heard = Arc::new(Heard::default());
        let to = heard.clone();
        let question = move |asked| Question {
            asked: Ticks(asked),
            to: to.clone(),
        };
        (Lookout::new(CpuCount::new(2).unwrap()), heard, question)
    }
    /// Whoever answers does it at 9.
    fn look(cpu: u32, asked: u64, answered: Option<u64>, saw: Result<Seen, Missed>) -> CpuLook {
        CpuLook {
            cpu: CpuId(cpu),
            asked: Ticks(asked),
            answered: answered.map(Ticks),
            saw,
        }
    }
    fn answer(lookout: &Lookout, cpu: u32, see: impl FnOnce() -> Result<Seen, CpuError>) {
        lookout.answer(CpuId(cpu), || Ticks(9), see)
    }

    /// The first question gets no answer in time. The second one does.
    #[test]
    fn each_question_ends_once() {
        let (lookout, heard, question) = two();
        answer(&lookout, 0, || unreachable!("nobody has asked"));
        let put = |cpu, asked| {
            let mut ended = Ended::default();
            lookout.put(CpuId(cpu), question(asked), &mut ended)
        };
        put(0, 1);
        put(0, 2);
        put(1, 2);
        answer(&lookout, 0, || Ok(Seen::Idle));
        answer(&lookout, 0, || unreachable!("it has answered already"));
        drop(lookout.close());
        let all = heard.0.lock().unwrap();
        let wanted = [
            look(0, 1, None, Err(Missed::Late)),
            look(0, 2, Some(9), Ok(Seen::Idle)),
            look(1, 2, None, Err(Missed::Late)),
        ];
        assert_eq!(*all, wanted, "a question has another end");
    }
    #[test]
    fn what_goes_wrong_is_said() {
        let (lookout, heard, question) = two();
        let mut ended = Ended::default();
        lookout.put(CpuId(7), question(1), &mut ended);
        lookout.put(CpuId(0), question(2), &mut ended);
        lookout.gives_up(CpuId(0), Missed::NotRunning, &mut ended);
        let early = heard.0.lock().unwrap().len();
        assert_eq!(early, 0, "whoever has a lock tells somebody");
        drop(ended);
        lookout.put(CpuId(1), question(3), &mut Ended::default());
        let refused = || Err(CpuError(std::io::Error::other("no such CPU")));
        answer(&lookout, 1, refused);
        drop(lookout.close());
        let all = std::mem::take(&mut *heard.0.lock().unwrap());
        let wanted = [
            look(7, 1, None, Err(Missed::NotRunning)),
            look(0, 2, None, Err(Missed::NotRunning)),
            look(1, 3, Some(9), Err(Missed::Refused("no such CPU".into()))),
        ];
        assert_eq!(all, wanted, "each of them ends once");
    }
    #[test]
    fn a_register_that_nobody_knows_is_no_zero() {
        let mut all = Registers::at(KernelVa(1 << 63));
        assert_eq!(all.get(TableRegister(7)), None);
        all.set(TableRegister(7), 0);
        all.set(TableRegister(32), 5);
        assert_eq!(all.get(TableRegister(7)), Some(0));
        assert_eq!(all.get(TableRegister(32)), None, "no CPU has that many");
        let printed = format!("{all:?}");
        assert_eq!(
            printed, "Registers { pc: KernelVa(0x8000000000000000), known: [7] }",
            "a program's number may be in it"
        );
        all.forget(TableRegister(7));
        assert_eq!(all.get(TableRegister(7)), None);
    }
}

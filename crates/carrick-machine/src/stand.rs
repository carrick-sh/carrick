//! How a machine stood when somebody gave up on it: what is on its way between the kernel and the host, what each CPU does, and what it has
//! noted last. As text for people, under the names that the debugger will have for them (#5451), and as JSON for a program.
use crate::{Crash, Noted, RegisterFile, Wreck};
use carrick_wire::{CpuId, EndOfSleep, Event, SlotId, Ticks, WakeKind};
use std::{
    fmt::{self, Debug, Display},
    num::{NonZeroU64, NonZeroU128},
};

/// All that the host can see without asking anybody. A CPU that goes on may have changed any of it already.
#[derive(Clone)]
pub struct Stand {
    /// The programs and their streams, a line for each.
    pub programs: Vec<String>,
    /// `None` if the kernel isn't there yet.
    pub kernel: Option<KernelStood>,
}
/// What the kernel and the host have to do with each other just then.
#[derive(Clone, Debug)]
pub struct KernelStood {
    /// How often the kernel says that it has rung for the host, read before `heard`.
    ///
    /// Bare: a count, as `heard`.
    pub rang: u64,
    /// How often the host has heard it.
    pub heard: u64,
    /// What the host hasn't answered yet.
    pub owed: Vec<Owed>,
    /// When all this was.
    pub now: Ticks,
    /// How often in a second the machine's counter goes up.
    pub counter_hz: NonZeroU64,
    /// In their order.
    pub cpus: Vec<CpuStood>,
}
/// A request that the host has taken, and not answered.
#[derive(Clone, Debug)]
pub struct Owed {
    /// Where it lies.
    pub slot: SlotId,
    /// What the kernel wants, or `None` if nobody can read it.
    pub asked: Option<String>,
}
/// What lies in one CPU's rings, and what it has noted.
#[derive(Clone, Debug)]
pub struct CpuStood {
    /// Which one.
    pub cpu: CpuId,
    /// How many of its requests the host hasn't taken.
    ///
    /// Bare: a count, as `answers`.
    pub requests: u32,
    /// How many of the host's answers it hasn't taken.
    pub answers: u32,
    /// The latest ones, the oldest first.
    pub notes: Vec<Noted>,
}
/// How many of a CPU's notes tell enough.
const NOTES: usize = 24;

/// What a CPU does, by its last note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Does {
    Sleeps,
    RunsAProgram,
    IsInTheKernel,
}
impl Does {
    fn of(last: &Noted) -> Does {
        match last.event {
            Event::Idle => Does::Sleeps,
            Event::EnterUser => Does::RunsAProgram,
            Event::LeaveUser
            | Event::Switch
            | Event::Wake
            | Event::FlushSent
            | Event::FlushDone
            | Event::RequestSent
            | Event::ReplySeen
            | Event::Fatal
            | Event::WaitsForLock => Does::IsInTheKernel,
        }
    }
    fn words(self) -> &'static str {
        match self {
            Does::Sleeps => "sleeps",
            Does::RunsAProgram => "is in a program",
            Does::IsInTheKernel => "is in the kernel",
        }
    }
}
impl Noted {
    /// If this is the first such note since the CPU slept.
    fn end_of_sleep(&self) -> Option<EndOfSleep> {
        let has_it = matches!(self.event, Event::Switch | Event::Idle);
        // A broken kernel may have written anything there.
        let end = EndOfSleep(u32::try_from(self.and).unwrap_or(u32::MAX));
        (has_it && !end.is_none()).then_some(end)
    }
}
/// Each thing that had come, by the name that JSON has for it, and in words.
fn causes(end: EndOfSleep) -> impl Iterator<Item = (&'static str, &'static str)> {
    let all = [
        (EndOfSleep::ALARM, "alarm", "its own alarm"),
        (EndOfSleep::WAKE, "wake", "another CPU"),
        (EndOfSleep::HOST, "host", "the host"),
        (EndOfSleep::EARLIER, "earlier", "an earlier time"),
    ];
    let its = all.into_iter().filter(move |(what, ..)| end.has(*what));
    its.map(|(_, name, words)| (name, words))
}
fn in_words(end: EndOfSleep) -> String {
    let all: Vec<_> = causes(end).map(|(_, words)| words).collect();
    if all.is_empty() {
        return format!("something unknown ({:#x})", end.0);
    }
    all.join(" and ")
}
impl KernelStood {
    fn since_zero_us(&self, Ticks(time): Ticks) -> u64 {
        let us = u128::from(time).saturating_mul(1_000_000);
        let us = us / NonZeroU128::from(self.counter_hz);
        u64::try_from(us).unwrap_or(u64::MAX)
    }
    /// How long ago that was, in microseconds.
    fn age(&self, time: u64) -> u64 {
        let now = self.since_zero_us(self.now);
        now.saturating_sub(self.since_zero_us(Ticks(time)))
    }
    fn latest(&self) -> Option<u64> {
        let all = self.cpus.iter().flat_map(|cpu| &cpu.notes);
        all.map(|note| note.time).max()
    }
}
impl CpuStood {
    fn last(&self) -> Option<&Noted> {
        self.notes.last()
    }
    /// The newest of those that we show, the oldest first.
    fn shown(&self) -> &[Noted] {
        let from = self.notes.len().saturating_sub(NOTES);
        self.notes.get(from..).unwrap_or_default()
    }
    /// Its last sleep that is over.
    fn last_sleep(&self) -> Option<(&Noted, EndOfSleep)> {
        let mut all = self.notes.iter().rev();
        all.find_map(|note| Some((note, note.end_of_sleep()?)))
    }
}
fn times(n: u64) -> String {
    match n {
        1 => "1 time".into(),
        n => format!("{n} times"),
    }
}

impl Display for Stand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("::requests")?;
        for line in &self.programs {
            write!(f, "\n{line}")?;
        }
        let Some(kernel) = &self.kernel else {
            return f.write_str("\nthere is no kernel yet");
        };
        write!(
            f,
            "\nthe kernel rang {}, and we heard {}",
            times(kernel.rang),
            kernel.heard
        )?;
        if kernel.rang > kernel.heard {
            f.write_str(": a bell is lost, or just on its way")?;
        }
        for Owed { slot, asked } in &kernel.owed {
            write!(f, "\nwe owe the kernel an answer in slot {}", slot.0)?;
            if let Some(asked) = asked {
                write!(f, ": {asked}")?;
            }
        }
        for cpu in &kernel.cpus {
            let CpuStood {
                cpu: CpuId(n),
                requests,
                answers,
                ..
            } = cpu;
            write!(
                f,
                "\ncpu {n}: {requests} requests that we haven't taken, {answers} answers that it hasn't taken"
            )?;
        }
        f.write_str("\n::cpus")?;
        for cpu in &kernel.cpus {
            let CpuId(n) = cpu.cpu;
            let Some(last) = cpu.last() else {
                write!(f, "\ncpu {n} hasn't noted anything")?;
                continue;
            };
            let (does, age) = (Does::of(last).words(), kernel.age(last.time));
            write!(f, "\ncpu {n} {does}, by its last note, {age}us old")?;
            if let Some((note, end)) = cpu.last_sleep() {
                let (by, age) = (in_words(end), kernel.age(note.time));
                write!(f, ". Its last sleep was ended by {by}, {age}us ago")?;
            }
        }
        f.write_str("\n::flight")?;
        match kernel.latest() {
            Some(time) => write!(
                f,
                "\nthe last note of all is {}us old: {time:#x}, by a counter that makes {} ticks a second",
                kernel.age(time),
                kernel.counter_hz
            )?,
            None => f.write_str("\nno CPU has noted anything")?,
        }
        for cpu in &kernel.cpus {
            write!(
                f,
                "\ncpu {}, its last notes, and how old they are:",
                cpu.cpu.0
            )?;
            for note in cpu.shown() {
                let (us, thread, about) = (kernel.age(note.time), note.thread, note.about);
                write!(f, " {us}us {:?}(thread {thread}, {about:#x}", note.event)?;
                if let Some(end) = note.end_of_sleep() {
                    write!(f, ", its sleep ended by {}", in_words(end))?;
                }
                if note.event == Event::Wake {
                    let what = if note.and == WakeKind::Nudge as u64 {
                        "nudge"
                    } else {
                        "queued"
                    };
                    write!(f, ", {what}")?;
                }
                f.write_str(")")?;
            }
        }
        Ok(())
    }
}

/// The same. A test that unwraps an error shows it like this, and somebody has to read that.
impl Debug for Stand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(self, f)
    }
}

/// JSON that is being written. It has only what is needed here, and no word of a guest can end a text.
struct Json(String);
impl Json {
    fn raw(&mut self, what: impl Display) {
        self.0.push_str(&what.to_string())
    }
    fn text(&mut self, what: &str) {
        self.0.push('"');
        for unit in what.encode_utf16() {
            match u8::try_from(unit) {
                Ok(b'"' | b'\\') | Err(_) | Ok(0..0x20 | 0x7f..) => {
                    self.raw(format_args!("\\u{unit:04x}"))
                }
                Ok(plain) => self.0.push(plain.into()),
            }
        }
        self.0.push('"')
    }
    /// More than some readers of JSON can hold as a number, such as an address.
    fn hex(&mut self, what: u64) {
        self.raw(format_args!("\"{what:#x}\""))
    }
    fn all<T>(&mut self, all: impl IntoIterator<Item = T>, mut each: impl FnMut(&mut Json, T)) {
        self.0.push('[');
        for (n, one) in all.into_iter().enumerate() {
            if n > 0 {
                self.0.push(',')
            }
            each(self, one)
        }
        self.0.push(']')
    }
    fn end_of_sleep(&mut self, end: Option<EndOfSleep>) {
        self.raw(",\"sleep_ended_by\":");
        match end {
            Some(end) => self.all(causes(end), |json, (name, _)| json.text(name)),
            None => self.raw("null"),
        }
    }
}
impl Wreck {
    /// All that is known, in one line. Whatever the machine was like, the names are the same ones and in the same order. What nobody knows is
    /// `null`. `form` goes up when a name changes or goes.
    ///
    /// Times are in microseconds before now. Numbers of threads and addresses are texts, in hexadecimal.
    pub fn json(&self) -> String {
        let mut json = Json(String::new());
        json.raw("{\"form\":1,\"why\":");
        json.text(&self.why);
        json.raw(",\"crashes\":");
        json.all(&self.crashes, |json, crash: &Crash| {
            json.raw(format_args!("{{\"cpu\":{},\"thread\":", crash.cpu.0));
            json.hex(crash.thread);
            json.raw(",\"why\":");
            json.text(&crash.why);
            json.raw(",\"site\":");
            json.all(crash.site, Json::hex);
            json.raw("}")
        });
        json.raw(",\"registers\":");
        json.all(&self.registers, |json, (cpu, RegisterFile(all))| {
            json.raw(format_args!("{{\"cpu\":{},\"all\":{{", cpu.0));
            for (n, (name, value)) in all.iter().enumerate() {
                if n > 0 {
                    json.raw(",")
                }
                json.text(name);
                json.raw(":");
                json.hex(*value)
            }
            json.raw("}}")
        });
        json.raw(",\"programs\":");
        let programs = self.stood.iter().flat_map(|stood| &stood.programs);
        json.all(programs, |json, line| json.text(line));
        let kernel = self.stood.as_ref().and_then(|stood| stood.kernel.as_ref());
        match kernel {
            Some(kernel) => kernel.json(&mut json),
            None => json.raw(",\"requests\":null,\"cpus\":null,\"flight\":null"),
        }
        json.raw("}");
        json.0
    }
}
impl KernelStood {
    fn json(&self, json: &mut Json) {
        let (rang, heard) = (self.rang, self.heard);
        json.raw(format_args!(
            ",\"requests\":{{\"rang\":{rang},\"heard\":{heard},\"owed\":"
        ));
        json.all(&self.owed, |json, Owed { slot, asked }| {
            json.raw(format_args!("{{\"slot\":{},\"asked\":", slot.0));
            match asked {
                Some(asked) => json.text(asked),
                None => json.raw("null"),
            }
            json.raw("}")
        });
        json.raw(",\"cpus\":");
        json.all(&self.cpus, |json, cpu| {
            let (n, requests, answers) = (cpu.cpu.0, cpu.requests, cpu.answers);
            json.raw(format_args!(
                "{{\"cpu\":{n},\"requests\":{requests},\"answers\":{answers}}}"
            ))
        });
        json.raw("},\"cpus\":");
        json.all(&self.cpus, |json, cpu| {
            json.raw(format_args!("{{\"cpu\":{},\"does\":", cpu.cpu.0));
            match cpu.last() {
                Some(last) => {
                    json.text(Does::of(last).words());
                    json.raw(format_args!(",\"last_note_us\":{}", self.age(last.time)))
                }
                None => json.raw("null,\"last_note_us\":null"),
            }
            let sleep = cpu.last_sleep();
            json.end_of_sleep(sleep.map(|(_, end)| end));
            json.raw(",\"sleep_ended_us\":");
            match sleep {
                Some((note, _)) => json.raw(self.age(note.time)),
                None => json.raw("null"),
            }
            json.raw("}")
        });
        json.raw(",\"flight\":");
        json.all(&self.cpus, |json, cpu| {
            json.raw(format_args!("{{\"cpu\":{},\"notes\":", cpu.cpu.0));
            json.all(cpu.shown(), |json, note| {
                let (number, us) = (note.number, self.age(note.time));
                json.raw(format_args!(
                    "{{\"number\":{number},\"us\":{us},\"event\":\"{:?}\",\"thread\":",
                    note.event
                ));
                json.hex(note.thread.into());
                json.raw(",\"about\":");
                json.hex(note.about);
                json.raw(",\"and\":");
                json.hex(note.and);
                json.end_of_sleep(note.end_of_sleep());
                json.raw("}")
            });
            json.raw("}")
        })
    }
}

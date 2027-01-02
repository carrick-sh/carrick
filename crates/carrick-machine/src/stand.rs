//! How a machine stood when somebody gave up on it: what is on its way between the kernel and the host, what each CPU does, and what it has
//! noted last. As text for people, under the names that the debugger will have for them (#5451), and as JSON for a program.
//!
//! **It never fills a gap with a plausible answer.** Somebody reads this when things have gone wrong, and believes it. What nobody could read,
//! what makes no sense and what isn't there are three different answers, and each is said.
use crate::{Crash, Note, Noted, RegisterFile, RingRead, Wreck};
use carrick_wire::{CpuId, EndOfSleep, Event, SLOTS, SlotId, Ticks, WakeKind, index, wrong};
use std::{
    fmt::{self, Debug, Display},
    num::{NonZeroI128, NonZeroU64},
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
    /// How often the kernel says that it has rung for the host, read before `heard`. So if a bell is lost, and a CPU rings between the two
    /// looks, both are the same, and only a later look shows it. While everybody sleeps that can't happen.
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
    /// How many of its requests the host hasn't taken, as its ring says. If that is more than there can be, the ring moved
    /// while we looked, or it's broken.
    ///
    /// Bare: a count, as `answers`.
    pub requests: u32,
    /// How many of the host's answers it hasn't taken.
    pub answers: u32,
    /// What it has noted.
    pub ring: RingRead,
}
/// How many of a CPU's notes tell enough.
const NOTES: usize = 24;

/// What a CPU does, by its last note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Does {
    Sleeps,
    RunsAProgram,
    IsInTheKernel,
    HasGivenUp,
}
impl Does {
    fn of(last: Event) -> Does {
        match last {
            Event::Idle => Does::Sleeps,
            Event::EnterUser => Does::RunsAProgram,
            Event::Fatal => Does::HasGivenUp,
            Event::LeaveUser
            | Event::Switch
            | Event::Wake
            | Event::FlushSent
            | Event::FlushDone
            | Event::RequestSent
            | Event::ReplySeen
            | Event::WaitsForLock
            | Event::UnknownCall => Does::IsInTheKernel,
        }
    }
    fn words(self) -> &'static str {
        match self {
            Does::Sleeps => "sleeps",
            Does::RunsAProgram => "is in a program",
            Does::IsInTheKernel => "is in the kernel",
            Does::HasGivenUp => "has given up",
        }
    }
    /// For a program.
    fn name(self) -> &'static str {
        match self {
            Does::Sleeps => "sleep",
            Does::RunsAProgram => "program",
            Does::IsInTheKernel => "kernel",
            Does::HasGivenUp => "fatal",
        }
    }
}
/// What had come when a sleep ended, as a note has it. A broken kernel may have written anything there.
///
/// Bare: that's why it isn't an [`EndOfSleep`] yet.
#[derive(Clone, Copy)]
struct Ended(u64);
impl Ended {
    /// If this is the first note since the CPU slept that says it.
    fn by(note: &Noted) -> Option<Ended> {
        let has_it = matches!(note.event, Event::Switch | Event::Idle);
        (has_it && note.and != 0).then_some(Ended(note.and))
    }
    /// Each thing that had come, by the name that JSON has for it, and in words. `None` if anything in it is unknown: then nobody knows
    /// whether the rest is right.
    fn causes(self) -> Option<Vec<(&'static str, &'static str)>> {
        let all = [
            (EndOfSleep::ALARM, "alarm", "its own alarm"),
            (EndOfSleep::WAKE, "wake", "another CPU"),
            (EndOfSleep::HOST, "host", "the host"),
            (EndOfSleep::EARLIER, "earlier", "an earlier time"),
        ];
        let known = all.iter().fold(0, |sum, (what, ..)| sum | what.0);
        if self.0 & !u64::from(known) != 0 && !wrong!(AnUnknownCauseIsLeftOut) {
            return None;
        }
        let its = all
            .into_iter()
            .filter(|(what, ..)| self.0 & u64::from(what.0) != 0);
        Some(its.map(|(_, name, words)| (name, words)).collect())
    }
    fn words(self) -> String {
        match self.causes() {
            Some(all) if all.is_empty() => "something that the kernel didn't note".into(),
            Some(all) => {
                let all: Vec<_> = all.into_iter().map(|(_, words)| words).collect();
                all.join(" and ")
            }
            None => format!("something unknown ({:#x})", self.0),
        }
    }
}
/// How old something is, in microseconds. Below 0 if its time is still to come, which no healthy machine shows.
///
/// Bare: a broken kernel's times fit into no duration.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Age(i128);
impl Age {
    fn is_to_come(self) -> bool {
        self.0 < 0
    }
    fn old(self) -> String {
        if self.is_to_come() {
            format!("which is {self}")
        } else {
            format!("{self} old")
        }
    }
    fn ago(self) -> String {
        if self.is_to_come() {
            self.to_string()
        } else {
            format!("{self} ago")
        }
    }
}
impl Display for Age {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let us = self.0.unsigned_abs();
        let when = if self.is_to_come() {
            " in the future"
        } else {
            ""
        };
        write!(f, "{us}us{when}")
    }
}
impl KernelStood {
    /// `time` is as a note has it.
    fn age(&self, time: u64) -> Age {
        let us = |time: u64| {
            let us = i128::from(time).saturating_mul(1_000_000);
            us.checked_div(NonZeroI128::from(self.counter_hz).get())
                .unwrap_or_default()
        };
        Age(us(self.now.0).saturating_sub(us(time)))
    }
    /// All that we could read, of every CPU.
    fn known(&self) -> impl Iterator<Item = &Noted> {
        let all = self.cpus.iter().flat_map(|cpu| &cpu.ring.notes);
        all.filter_map(Note::known)
    }
    /// The youngest of those, but for any whose time is still to come: one broken clock mustn't hide what the others say.
    fn latest(&self) -> Option<&Noted> {
        let all = self.known();
        let all = all.filter(|note| !self.age(note.time).is_to_come());
        all.max_by_key(|note| note.time)
    }
}
impl RingRead {
    /// How many notes it has made that are later than all that we have.
    fn since(&self) -> u64 {
        let have = self.notes.last();
        let have = have.map_or(0, |last| last.number().saturating_add(1));
        self.made.saturating_sub(have)
    }
    /// The newest of those that we show, the oldest first.
    fn shown(&self) -> &[Note] {
        let from = self.notes.len().saturating_sub(NOTES);
        self.notes.get(from..).unwrap_or_default()
    }
    /// Its last sleep that is over, as far as these say.
    fn last_sleep(&self) -> LastSleep<'_> {
        // It has nothing about a sleep. If the CPU slept before it, that says something too.
        let mut after: Option<&Noted> = None;
        for note in self.notes.iter().rev() {
            let note = match note {
                Note::Known(note) => note,
                Note::Strange { number, .. } if !wrong!(ASleepBehindAStrangeNote) => {
                    return LastSleep::NobodyKnows { strange: *number };
                }
                Note::Strange { .. } => continue,
            };
            if !matches!(note.event, Event::Switch | Event::Idle) {
                continue;
            }
            if let (Some(after), Event::Idle) = (after, note.event) {
                return LastSleep::Over(after, Ended(0));
            }
            if let Some(end) = Ended::by(note) {
                return LastSleep::Over(note, end);
            }
            after = Some(note)
        }
        LastSleep::NotThere
    }
    /// For a program: what we know of its last note.
    fn last_is(&self) -> &'static str {
        match self.notes.last() {
            Some(Note::Known(_)) => "known",
            Some(Note::Strange { .. }) => "strange",
            None if self.made == 0 => "never",
            None => "unread",
        }
    }
}
/// What a CPU's notes say about its last sleep that is over.
enum LastSleep<'a> {
    /// The first note after it, and what that has.
    Over(&'a Noted, Ended),
    /// This note makes no sense, and it may have been the one that said it.
    ///
    /// Bare: a note's number, as in [`Noted`].
    NobodyKnows { strange: u64 },
    /// None of them says anything about one.
    NotThere,
}
impl<'a> LastSleep<'a> {
    fn over(self) -> Option<(&'a Noted, Ended)> {
        match self {
            LastSleep::Over(note, end) => Some((note, end)),
            LastSleep::NobodyKnows { .. } | LastSleep::NotThere => None,
        }
    }
}
/// How many lie in a ring of requests or answers. `None` if it says more than there can be.
fn in_ring(says: u32) -> Option<u32> {
    (index(says.into()) <= SLOTS).then_some(says)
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
            f.write_str(": a bell is lost or just on its way, or the count is wrong")?;
        }
        if kernel.rang < kernel.heard {
            f.write_str(": it rang while we looked, or the count is wrong")?;
        }
        for Owed { slot, asked } in &kernel.owed {
            let asked = asked.as_deref();
            let asked = asked.unwrap_or("nobody can read what it wants");
            write!(
                f,
                "\nwe owe the kernel an answer in slot {}: {asked}",
                slot.0
            )?;
        }
        for cpu in &kernel.cpus {
            let CpuId(n) = cpu.cpu;
            let both = [
                (cpu.requests, "requests that we haven't taken"),
                (cpu.answers, "answers that it hasn't taken"),
            ];
            let both = both.map(|(says, what)| match in_ring(says) {
                Some(count) => format!("{count} {what}"),
                None => {
                    format!("nobody knows how many {what} (its ring says {says}, so it moved while we looked, or is broken)")
                }
            });
            write!(f, "\ncpu {n}: {}", both.join(", "))?;
        }
        f.write_str("\n::cpus")?;
        for CpuStood { cpu, ring, .. } in &kernel.cpus {
            let (CpuId(n), made, since) = (cpu, ring.made, ring.since());
            match ring.notes.last() {
                None if made == 0 => {
                    write!(f, "\ncpu {n}: its ring says that it never made a note")?;
                    continue;
                }
                None => {
                    write!(
                        f,
                        "\ncpu {n} has made {made} notes, and we could read none: it went on too fast, or its ring is broken"
                    )?;
                    continue;
                }
                Some(Note::Strange { number, event }) => write!(
                    f,
                    "\ncpu {n}: nobody knows what it does. The last note that we have, number {number}, says {event:#x}, and there is no such event"
                )?,
                Some(Note::Known(last)) => {
                    let (does, age) = (Does::of(last.event).words(), kernel.age(last.time).old());
                    let which = if since == 0 {
                        "its last note"
                    } else {
                        "the last note that we have"
                    };
                    write!(f, "\ncpu {n} {does}, by {which}, {age}")?
                }
            }
            if since > 0 {
                write!(f, ". It has made {since} more since")?;
            }
            match ring.last_sleep() {
                LastSleep::Over(note, end) => write!(
                    f,
                    ". As far as we can see, its last sleep was ended by {}, {}",
                    end.words(),
                    kernel.age(note.time).ago()
                )?,
                LastSleep::NobodyKnows { strange } => write!(
                    f,
                    ". Nobody knows what ended its last sleep, because note {strange} makes no sense"
                )?,
                LastSleep::NotThere => {
                    f.write_str(". No note that we have says what ended a sleep")?
                }
            }
        }
        f.write_str("\n::flight")?;
        let all_read = kernel.cpus.iter().all(|CpuStood { ring, .. }| {
            ring.since() == 0 && ring.notes.iter().all(|note| note.known().is_some())
        });
        let to_come = |note: &Noted| kernel.age(note.time).is_to_come();
        let to_come = kernel.known().filter(|note| to_come(note)).count();
        match kernel.latest() {
            Some(note) => write!(
                f,
                "\nthe last note of all{}{} is {}: {:#x}, by a counter that makes {} ticks a second",
                if all_read { "" } else { " that we could read" },
                if to_come == 0 {
                    ""
                } else {
                    " that isn't from the future"
                },
                kernel.age(note.time).old(),
                note.time,
                kernel.counter_hz
            )?,
            None if to_come > 0 => {
                f.write_str("\nno note that we could read is from before now")?
            }
            None if all_read => f.write_str("\nevery ring says that its CPU never made a note")?,
            None => f.write_str("\nthere are notes, and we could read none")?,
        }
        if to_come > 0 {
            write!(
                f,
                "\nnotes from the future: {to_come}, so a clock or a ring is wrong"
            )?
        }
        for CpuStood { cpu, ring, .. } in &kernel.cpus {
            let CpuId(n) = cpu;
            if ring.notes.is_empty() {
                write!(f, "\ncpu {n}: none of its {} notes", ring.made)?;
                continue;
            }
            write!(
                f,
                "\ncpu {n}, the last notes that we have, and how old they are:"
            )?;
            for note in ring.shown() {
                let note = match note {
                    Note::Known(note) => note,
                    Note::Strange { number, event } => {
                        write!(
                            f,
                            " (number {number} says {event:#x}, and there is no such event)"
                        )?;
                        continue;
                    }
                };
                let (age, thread, about) = (kernel.age(note.time), note.thread, note.about);
                write!(f, " {age} {:?}(thread {thread}, {about:#x}", note.event)?;
                if let Some(end) = Ended::by(note) {
                    write!(f, ", its sleep ended by {}", end.words())?;
                }
                if note.event == Event::Wake {
                    const QUEUED: u64 = WakeKind::Queued as u64;
                    const NUDGE: u64 = WakeKind::Nudge as u64;
                    match note.and {
                        QUEUED => f.write_str(", queued")?,
                        NUDGE => f.write_str(", nudge")?,
                        other => write!(f, ", for something unknown ({other:#x})")?,
                    }
                }
                f.write_str(")")?;
            }
            if ring.since() > 0 {
                write!(f, " and {} more since", ring.since())?;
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
    fn or_null<T>(&mut self, what: Option<T>, writes: impl FnOnce(&mut Json, T)) {
        match what {
            Some(what) => writes(self, what),
            None => self.raw("null"),
        }
    }
    fn number(&mut self, what: impl Display) {
        self.raw(what)
    }
    fn ended_by(&mut self, end: Option<Ended>) {
        self.raw(",\"sleep_ended_by\":");
        self.or_null(end, |json, end| {
            let all = end.causes().unwrap_or_else(|| vec![("unknown", "")]);
            json.all(all, |json, (name, _)| json.text(name))
        })
    }
}
impl Wreck {
    /// All that is known, in one line. Whatever the machine was like, the names are the same ones and in the same order. What nobody knows is
    /// `null`. `form` goes up when a name changes or goes.
    ///
    /// Times are in microseconds before now. Numbers of threads and addresses are texts, in hexadecimal.
    ///
    /// Of each CPU, `notes` says how many it has made, and `unread` how many of them came after the last one that we have. `last_note` is
    /// `never` if its ring says that it has made none, `unread` if we could read none, `strange` if nobody understands it, and else `known`. Only then
    /// `does` is `sleep`, `program`, `kernel` or `fatal`. If anything in `sleep_ended`, the number in the kernel's note, is unknown,
    /// `sleep_ended_by` is `["unknown"]`. It's `[]` if the CPU slept and didn't note what ended that. It's `null` if
    /// no note that we have says it, or if one of them makes no sense and may have said it. That doesn't mean that the CPU never slept.
    ///
    /// `registers` is `null` if nobody read any. `programs` is `null` if nobody looked how the machine stood. If somebody did and `requests`
    /// is `null`, there was no kernel yet. `left_behind` has the numbers of the CPUs that the machine ended without.
    pub fn json(&self) -> String {
        let registers = Some(&self.registers[..]).filter(|all| !all.is_empty());
        json(
            &self.why,
            Some(&self.crashes),
            registers,
            self.stood.as_ref(),
            Some(&self.left_behind),
        )
    }
}
impl Stand {
    /// As [`Wreck::json`], before anybody has looked for a crash, read a register or waited for a CPU. So all three are `null`.
    pub fn json(&self, why: &str) -> String {
        json(why, None, None, Some(self), None)
    }
}
/// `None` is what nobody has looked for.
fn json(
    why: &str,
    crashes: Option<&[Crash]>,
    registers: Option<&[(CpuId, RegisterFile)]>,
    stood: Option<&Stand>,
    left_behind: Option<&[CpuId]>,
) -> String {
    let mut json = Json(String::new());
    json.raw("{\"form\":1,\"why\":");
    json.text(why);
    json.raw(",\"crashes\":");
    json.or_null(crashes, |json, all| {
        json.all(all, |json, crash: &Crash| {
            json.raw(format_args!("{{\"cpu\":{},\"thread\":", crash.cpu.0));
            json.hex(crash.thread);
            json.raw(",\"why\":");
            json.text(&crash.why);
            json.raw(",\"site\":");
            json.all(crash.site, Json::hex);
            json.raw("}")
        })
    });
    json.raw(",\"registers\":");
    json.or_null(registers, |json, all| {
        json.all(all, |json, (cpu, RegisterFile(all))| {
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
        })
    });
    json.raw(",\"programs\":");
    json.or_null(stood, |json, stood| {
        json.all(&stood.programs, |json, line| json.text(line))
    });
    let kernel = stood.and_then(|stood| stood.kernel.as_ref());
    match kernel {
        Some(kernel) => kernel.json(&mut json),
        None => json.raw(",\"requests\":null,\"cpus\":null,\"flight\":null"),
    }
    json.raw(",\"left_behind\":");
    json.or_null(left_behind, |json, all| {
        json.all(all, |json, cpu| json.number(cpu.0))
    });
    json.raw("}");
    json.0
}
impl KernelStood {
    fn json(&self, json: &mut Json) {
        let (rang, heard) = (self.rang, self.heard);
        json.raw(format_args!(
            ",\"requests\":{{\"rang\":{rang},\"heard\":{heard},\"owed\":"
        ));
        json.all(&self.owed, |json, Owed { slot, asked }| {
            json.raw(format_args!("{{\"slot\":{},\"asked\":", slot.0));
            json.or_null(asked.as_deref(), Json::text);
            json.raw("}")
        });
        json.raw(",\"cpus\":");
        json.all(&self.cpus, |json, cpu| {
            json.raw(format_args!("{{\"cpu\":{},\"requests\":", cpu.cpu.0));
            json.or_null(in_ring(cpu.requests), Json::number);
            json.raw(",\"answers\":");
            json.or_null(in_ring(cpu.answers), Json::number);
            json.raw("}")
        });
        json.raw("},\"cpus\":");
        json.all(&self.cpus, |json, CpuStood { cpu, ring, .. }| {
            let last = ring.notes.last().and_then(Note::known);
            let (made, since, is) = (ring.made, ring.since(), ring.last_is());
            json.raw(format_args!(
                "{{\"cpu\":{},\"notes\":{made},\"unread\":{since},\"last_note\":\"{is}\",\"does\":",
                cpu.0
            ));
            json.or_null(last, |json, last| json.text(Does::of(last.event).name()));
            json.raw(",\"last_note_us\":");
            json.or_null(last, |json, last| json.number(self.age(last.time).0));
            let sleep = ring.last_sleep().over();
            json.ended_by(sleep.map(|(_, end)| end));
            json.raw(",\"sleep_ended\":");
            json.or_null(sleep, |json, (_, end)| json.hex(end.0));
            json.raw(",\"sleep_ended_us\":");
            json.or_null(sleep, |json, (note, _)| json.number(self.age(note.time).0));
            json.raw("}")
        });
        json.raw(",\"flight\":");
        json.all(&self.cpus, |json, CpuStood { cpu, ring, .. }| {
            json.raw(format_args!("{{\"cpu\":{},\"notes\":", cpu.0));
            json.all(ring.shown(), |json, note| {
                json.raw(format_args!("{{\"number\":{},\"us\":", note.number()));
                let known = note.known();
                json.or_null(known, |json, note| json.number(self.age(note.time).0));
                json.raw(",\"event\":");
                json.or_null(known, |json, note| json.text(&format!("{:?}", note.event)));
                json.raw(",\"unknown_event\":");
                let strange = match note {
                    Note::Known(_) => None,
                    Note::Strange { event, .. } => Some(*event),
                };
                json.or_null(strange, |json, event| json.hex(event.into()));
                json.raw(",\"thread\":");
                json.or_null(known, |json, note| json.hex(note.thread.into()));
                json.raw(",\"about\":");
                json.or_null(known, |json, note| json.hex(note.about));
                json.raw(",\"and\":");
                json.or_null(known, |json, note| json.hex(note.and));
                json.ended_by(known.and_then(Ended::by));
                json.raw("}")
            });
            json.raw("}")
        })
    }
}

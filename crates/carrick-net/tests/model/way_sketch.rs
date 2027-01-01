//! The protocol of a connection as a sketch, before its code: two ends, two directions, and every order in which a few programs can use them.
//! `NETWORK.md` has the rules (section 2), what a face shows (section 4) and the steps (section 6).
//!
//! One step is one lock hold, or one copy. What happens inside a hold nobody sees, so this needs no model of memory, and a search through all states is
//! complete. The gates and the turns themselves have their models in `carrick-sync`, and the lines of a direction in `pipe/model.rs`.
//!
//! **What must hold:**
//!
//! - Each end that programs can come to is one that they can come to with [`Shape::Whole`]. There each turn and each close is over at once.
//! - Whoever sleeps at the end has nothing to wake for.
//! - Bytes that nobody can read any more have broken the connection, and nothing else has.
//!
//! The other [shapes](Shape) are mistakes. The model has to find each of them.
//!
//! **Who has a socket when a close comes beside a call?** The number has it, and so has each call that is in there, asleep or not. The close takes only
//! the number away. Whoever leaves last, by a close, at the end of a call or by a kill, ends the connection, in two steps:
//!
//! 1. In one hold of its own face it says that nobody is here any more, and looks whether there are bytes that nobody has read.
//! 2. In one hold of the other face it says what follows from that: the end, or a break if there were some.
//!
//! In between, a writer at the other end may still put bytes in. It shows them in a hold of the first face too, and finds there that nobody is here. So
//! nobody will ever read them, and it says "broken" at its own face. Of the two, whoever comes second to that face sees what the first one left.
//!
//! On Windows the close of the last handle also [sends the calls away](Does::Close). Each says at its face that the socket breaks off, and then leaves. The last
//! of them ends the connection by the same two steps. So there is only one way out, and no call has to know whether others are in there.
use std::collections::HashSet;

/// A direction has room for so many bytes, and room shows once so many are free.
const MOST: usize = 3;
const SHOWS_AT: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// As if each turn and each close took no time. That's what programs can count on.
    Whole,
    /// Ours.
    Ours,
    /// A close says that it was clean, whatever is unread.
    ACloseDoesntLook,
    /// A writer that puts bytes in doesn't look whether their reader has gone.
    AWriterDoesntSeeThatTheReaderHasGone,
    /// A break reaches only the direction that the other end reads.
    ABreakReachesOneDirection,
    /// A break is shown in two holds, one for each direction.
    ABreakIsTwoHolds,
    /// A shutdown marks the end while a writer has the turn.
    AShutdownTakesNoTurn,
    /// The first who closes ends the connection, whoever still sleeps there.
    ACloseForgetsWhoSleeps,
    /// Who finds an end or a break forgets what had come before.
    TheEndHidesTheBytes,
    /// A later break takes the place of an end.
    ABreakAfterTheEndCounts,
    /// Whoever says that it breaks off has to be the last one, or nobody hears of it.
    ABreakOffIsItsOwn,
    /// An end is shown at the other face first. That one may close and break this direction before its own end has ended it.
    TheOtherEndHearsFirst,
    /// A writer that finds its reader gone says so only of what it sends. Until the closer comes to its second hold, a read there still hears "nothing yet".
    AWriterBreaksOnlyItsOwn,
    /// Whoever is sent away by a close says nothing of that.
    WhoeverIsSentAwayLeavesInSilence,
}
/// What an end has heard of a direction. The first thing stays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Direction {
    Open,
    Ended,
    Broken,
}
use Direction::{Broken, Ended, Open};
/// How the last one has left.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum How {
    Clean,
    WithSomethingUnread,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Face {
    bytes: bool,
    room: bool,
    comes: Direction,
    goes: Direction,
    /// Its own reading is over: nobody waits for bytes any more.
    reads_no_more: bool,
    /// Whoever waits here goes: the close of a Windows program says so.
    ends_waits: bool,
    /// Nobody is at this end any more.
    has_gone: bool,
    /// Its end is a break, whoever is the last one.
    breaks_off: bool,
}
impl Face {
    fn hears(&mut self, how: How, shape: Shape) {
        let what = match how {
            How::Clean => Ended,
            How::WithSomethingUnread => Broken,
        };
        if self.comes == Open || shape == Shape::ABreakAfterTheEndCounts && what == Broken {
            self.comes = what
        }
        if what == Broken {
            self.stops_sending(Broken)
        }
    }
    fn stops_sending(&mut self, why: Direction) {
        if self.goes == Open {
            self.goes = why
        }
    }
}

/// One call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Does {
    /// Until all of them are in.
    Write(usize),
    /// Until there is one, and then up to so many.
    Read(usize),
    /// The same two, for somebody who mustn't wait.
    WriteNow(usize),
    ReadNow(usize),
    EndSending,
    EndReading,
    /// Waits until the other end says something about its end, and tells all that it sees.
    HearsOfTheEnd,
    /// The number closes. With `true` whoever waits goes, as on Windows.
    Close(bool),
    /// It breaks off, whatever is unread.
    BreakOff,
}
use Does::*;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Said {
    Moved(usize),
    TheEnd,
    IsBroken,
    WouldWait,
    /// Its own side has ended that.
    Over,
    /// The socket has closed under it.
    Closed,
    Done,
    Sees(Direction, Direction),
}
/// Where a call is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Step {
    /// It wants the turn.
    Begins,
    /// It has the turn. Everything down to `ShowsRoom` is in it.
    Looks,
    Copies,
    ShowsBytes,
    ShowsRoom,
    /// It is a writer, and its reader had gone. So nobody can read its bytes, and that is a break.
    SaysItBroke,
    /// Nothing was there for it.
    Sleeps,
    /// It's the last one at its end, and leaves.
    Leaves,
    /// It has said how, and now the other face hears of it.
    TellsTheOther(How),
    /// Only in [`Shape::ABreakIsTwoHolds`].
    TellsTheRest,
    Gone,
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Program {
    /// Which end it has.
    end: usize,
    todo: Vec<Does>,
    step: Step,
    /// Bytes of this call.
    done: usize,
    /// Its own face, as it was when the call looked.
    seen: Option<Face>,
    /// It has a number, or a call is in there. The connection ends with the last of them.
    has: bool,
    /// Only for [`Shape::ABreakOffIsItsOwn`].
    breaks_off: bool,
    said: Vec<Said>,
    /// What it has read, in this order.
    got: Vec<u8>,
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Way {
    faces: [Face; 2],
    /// What end 0 has written, and end 1 reads. Then the other one.
    halves: [Half; 2],
    programs: Vec<Program>,
    /// Somebody else has this end too, and does nothing.
    stays: [bool; 2],
    may_kill: Option<usize>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Half {
    bytes: Vec<u8>,
    /// How many have ever come, so that each has a name.
    came: u8,
    turn: Option<usize>,
}
/// All that somebody can tell afterwards.
type End = (Vec<(Vec<Said>, Vec<u8>, bool)>, [Option<Shown>; 2]);
/// What an end that is still there shows, and how many bytes it can still read.
type Shown = (bool, bool, Direction, Direction, usize);

impl Way {
    fn new(programs: &[(usize, &[Does])]) -> Way {
        let face = Face {
            bytes: false,
            room: true,
            comes: Open,
            goes: Open,
            reads_no_more: false,
            ends_waits: false,
            has_gone: false,
            breaks_off: false,
        };
        let programs = programs.iter().map(|&(end, todo)| Program {
            end,
            todo: todo.to_vec(),
            step: Step::Begins,
            done: 0,
            seen: None,
            has: true,
            breaks_off: false,
            said: vec![],
            got: vec![],
        });
        Way {
            faces: [face; 2],
            halves: Default::default(),
            programs: programs.collect(),
            stays: [false; 2],
            may_kill: None,
        }
    }
    fn stays(mut self, end: usize) -> Way {
        self.stays[end] = true;
        self
    }
    fn kills(mut self, who: usize) -> Way {
        self.may_kill = Some(who);
        self
    }
    /// So many bytes are there before.
    fn has(mut self, end: usize, bytes: usize) -> Way {
        for _ in 0..bytes {
            self.halves[end].puts_one()
        }
        self.faces[1 - end].bytes = bytes > 0;
        self.faces[end].room = MOST - bytes >= SHOWS_AT;
        self
    }

    /// Whether it waits just now for something that isn't there.
    fn sleeps(&self, who: usize) -> bool {
        let program = &self.programs[who];
        let face = &self.faces[program.end];
        if program.step != Step::Sleeps || face.ends_waits {
            return false;
        }
        match program.todo.first() {
            Some(Read(_)) => !face.bytes && face.comes == Open && !face.reads_no_more,
            Some(Write(_)) => !face.room && face.goes == Open,
            Some(HearsOfTheEnd) => face.comes == Open,
            Some(WriteNow(_) | ReadNow(_) | EndSending | EndReading | Close(_) | BreakOff)
            | None => false,
        }
    }
    fn can_go(&self, who: usize) -> bool {
        let program = &self.programs[who];
        match program.step {
            Step::Gone => false,
            Step::Sleeps => !self.sleeps(who),
            Step::Begins => match program
                .todo
                .first()
                .and_then(|does| self.half_of(program, *does))
            {
                Some(half) => self.halves[half].turn.is_none(),
                None => true,
            },
            Step::Looks
            | Step::Copies
            | Step::ShowsBytes
            | Step::ShowsRoom
            | Step::SaysItBroke
            | Step::Leaves
            | Step::TellsTheOther(_)
            | Step::TellsTheRest => true,
        }
    }
    /// In which direction a call works. That of a shutdown needs the turn too.
    fn half_of(&self, program: &Program, does: Does) -> Option<usize> {
        match does {
            Write(_) | WriteNow(_) | EndSending => Some(program.end),
            Read(_) | ReadNow(_) => Some(1 - program.end),
            EndReading | HearsOfTheEnd | Close(_) | BreakOff => None,
        }
    }
    /// It's in the middle of something that is one step for everybody else.
    fn is_inside(&self, who: usize) -> bool {
        match self.programs[who].step {
            Step::Begins | Step::Sleeps | Step::Gone | Step::Leaves => false,
            Step::Looks
            | Step::Copies
            | Step::ShowsBytes
            | Step::ShowsRoom
            | Step::SaysItBroke
            | Step::TellsTheOther(_)
            | Step::TellsTheRest => true,
        }
    }
    /// A call is over.
    fn says(&mut self, who: usize, said: Said) {
        let program = &mut self.programs[who];
        program.said.push(said);
        program.done = 0;
        program.todo.remove(0);
        program.step = Step::Begins
    }
    fn goes_away(&mut self, who: usize, shape: Shape) {
        let end = self.programs[who].end;
        self.programs[who].has = false;
        let others = self
            .programs
            .iter()
            .any(|other| other.end == end && other.has);
        // A call that sleeps has the socket too.
        let others = others && shape != Shape::ACloseForgetsWhoSleeps;
        let is_last = !others && !self.stays[end];
        let is_first = !self.faces[end].has_gone;
        self.programs[who].step = if is_last && is_first {
            Step::Leaves
        } else {
            Step::Gone
        }
    }
    /// Its next step that others can see. Nobody else can look at the bytes of a turn, so taking it, looking and copying are one step, as long as
    /// everybody respects it.
    fn goes(&mut self, who: usize, shape: Shape) {
        self.moves(who, shape);
        while shape != Shape::AShutdownTakesNoTurn
            && matches!(self.programs[who].step, Step::Looks | Step::Copies)
        {
            self.moves(who, shape)
        }
    }
    fn moves(&mut self, who: usize, shape: Shape) {
        let program = self.programs[who].clone();
        let (end, other) = (program.end, 1 - program.end);
        let does = program.todo.first().copied();
        let next = match program.step {
            Step::Gone => unreachable!("it has gone"),
            Step::Begins | Step::Sleeps => return self.begins(who, shape),
            Step::Looks => {
                self.programs[who].seen = Some(self.faces[end]);
                Step::Copies
            }
            Step::Copies => {
                self.copies(who, shape);
                Step::ShowsBytes
            }
            Step::ShowsBytes => {
                let (half, reader) = self.direction(&program);
                let face = &mut self.faces[reader];
                face.bytes = !self.halves[half].bytes.is_empty();
                if does == Some(EndSending) && face.comes == Open {
                    face.comes = Ended
                }
                let sees = shape != Shape::AWriterDoesntSeeThatTheReaderHasGone;
                if face.has_gone && face.bytes && sees {
                    Step::SaysItBroke
                } else {
                    Step::ShowsRoom
                }
            }
            Step::SaysItBroke => {
                if shape == Shape::AWriterBreaksOnlyItsOwn {
                    self.faces[end].stops_sending(Broken)
                } else {
                    self.faces[end].hears(How::WithSomethingUnread, shape)
                }
                Step::ShowsRoom
            }
            Step::ShowsRoom => {
                let (half, reader) = self.direction(&program);
                let half = &mut self.halves[half];
                let face = &mut self.faces[1 - reader];
                face.room = MOST - half.bytes.len() >= SHOWS_AT;
                if does == Some(EndSending) && shape == Shape::TheOtherEndHearsFirst {
                    face.stops_sending(Ended)
                }
                if half.turn == Some(who) {
                    half.turn = None
                }
                return self.after_the_turn(who, shape);
            }
            Step::Leaves => {
                let face = &mut self.faces[end];
                let unread = face.bytes && shape != Shape::ACloseDoesntLook;
                let breaks_off = if shape == Shape::ABreakOffIsItsOwn {
                    program.breaks_off
                } else {
                    face.breaks_off
                };
                let how = if unread || breaks_off {
                    How::WithSomethingUnread
                } else {
                    How::Clean
                };
                face.has_gone = true;
                Step::TellsTheOther(how)
            }
            Step::TellsTheOther(how) => {
                let face = &mut self.faces[other];
                let before = face.goes;
                face.hears(how, shape);
                let broke = how == How::WithSomethingUnread;
                if shape == Shape::ABreakReachesOneDirection {
                    face.goes = before;
                    Step::Gone
                } else if shape == Shape::ABreakIsTwoHolds && broke {
                    face.goes = before;
                    Step::TellsTheRest
                } else {
                    Step::Gone
                }
            }
            Step::TellsTheRest => {
                self.faces[other].stops_sending(Broken);
                Step::Gone
            }
        };
        self.programs[who].step = next
    }
    /// A new call, or one that has slept.
    fn begins(&mut self, who: usize, shape: Shape) {
        let program = self.programs[who].clone();
        let end = program.end;
        let Some(does) = program.todo.first().copied() else {
            return self.goes_away(who, shape);
        };
        match does {
            Read(_) | ReadNow(_) | Write(_) | WriteNow(_) | EndSending => {
                let half = self.direction(&program).0;
                let turn = &mut self.halves[half].turn;
                let waits = does != EndSending || shape != Shape::AShutdownTakesNoTurn;
                self.programs[who].step = if !waits {
                    Step::Looks
                } else if turn.is_some() {
                    // It has been woken, and somebody was faster. Now it waits for the turn.
                    Step::Begins
                } else {
                    *turn = Some(who);
                    Step::Looks
                }
            }
            EndReading => {
                self.faces[end].reads_no_more = true;
                self.says(who, Said::Done)
            }
            HearsOfTheEnd => {
                let face = self.faces[end];
                if face.comes != Open {
                    self.says(who, Said::Sees(face.comes, face.goes))
                } else if face.ends_waits {
                    self.says(who, Said::Closed)
                } else {
                    self.programs[who].step = Step::Sleeps
                }
            }
            Close(ends_waits) => {
                self.faces[end].ends_waits |= ends_waits;
                self.says(who, Said::Done);
                self.goes_away(who, shape)
            }
            BreakOff => {
                self.programs[who].breaks_off = true;
                self.faces[end].breaks_off = true;
                self.says(who, Said::Done);
                self.goes_away(who, shape)
            }
        }
    }
    /// The half of its call, and who reads that.
    fn direction(&self, program: &Program) -> (usize, usize) {
        let does = program.todo.first().expect("it does something");
        let half = self.half_of(program, *does).expect("it has a direction");
        (half, 1 - half)
    }
    fn copies(&mut self, who: usize, shape: Shape) {
        let program = &mut self.programs[who];
        let (end, seen) = (program.end, program.seen.expect("it has looked"));
        match program.todo[0] {
            Write(n) | WriteNow(n) => {
                let half = &mut self.halves[end];
                while seen.goes == Open && program.done < n && half.bytes.len() < MOST {
                    half.puts_one();
                    program.done += 1
                }
            }
            Read(n) | ReadNow(n) => {
                let bytes = &mut self.halves[1 - end].bytes;
                if seen.comes == Open || shape != Shape::TheEndHidesTheBytes {
                    program.done = bytes.len().min(n);
                    program.got.extend(bytes.drain(..program.done))
                }
            }
            EndSending if shape == Shape::TheOtherEndHearsFirst => {}
            EndSending => self.faces[end].stops_sending(Ended),
            EndReading | HearsOfTheEnd | Close(_) | BreakOff => unreachable!("it has no turn"),
        }
    }
    /// The call is over, or it sleeps.
    fn after_the_turn(&mut self, who: usize, shape: Shape) {
        let program = &self.programs[who];
        let (done, does) = (program.done, program.todo[0]);
        let seen = program.seen.expect("it has looked");
        let all = match does {
            Write(n) | WriteNow(n) => n,
            Read(_) | ReadNow(_) | EndSending | EndReading | HearsOfTheEnd | Close(_)
            | BreakOff => 1,
        };
        let over = match does {
            Read(_) | ReadNow(_) if seen.reads_no_more => Some(Said::TheEnd),
            Read(_) | ReadNow(_) => match seen.comes {
                Open => None,
                Ended => Some(Said::TheEnd),
                Broken => Some(Said::IsBroken),
            },
            EndSending => Some(Said::Done),
            EndReading | HearsOfTheEnd | Close(_) | BreakOff => unreachable!("it has no turn"),
            Write(_) | WriteNow(_) => match seen.goes {
                Open => None,
                Ended => Some(Said::Over),
                Broken => Some(Said::IsBroken),
            },
        };
        let closed = seen.ends_waits.then_some(Said::Closed);
        let mustnt = matches!(does, ReadNow(_) | WriteNow(_)).then_some(Said::WouldWait);
        let said = match over.or(mustnt).or(closed) {
            _ if done >= all => Some(Said::Moved(done)),
            Some(_) if done > 0 => Some(Said::Moved(done)),
            said => said,
        };
        if said == Some(Said::Closed) && shape != Shape::WhoeverIsSentAwayLeavesInSilence {
            let end = self.programs[who].end;
            self.faces[end].breaks_off = true
        }
        match said {
            Some(said) => self.says(who, said),
            None => self.programs[who].step = Step::Sleeps,
        }
    }

    /// It is killed where it waits. Whoever has the turn finishes that first, and nobody sees the difference.
    fn can_be_killed(&self, who: usize) -> bool {
        let program = &self.programs[who];
        self.may_kill == Some(who)
            && !program.todo.is_empty()
            && matches!(program.step, Step::Begins | Step::Sleeps)
    }
    fn nexts(&self, shape: Shape) -> Vec<Way> {
        let all = 0..self.programs.len();
        let inside = all.clone().find(|who| self.is_inside(*who));
        let alone = inside.filter(|_| shape == Shape::Whole);
        let mut nexts = vec![];
        for who in all.filter(|who| alone.is_none_or(|alone| alone == *who)) {
            if self.can_go(who) {
                let mut next = self.clone();
                next.goes(who, shape);
                nexts.push(next)
            }
            if self.can_be_killed(who) {
                let mut next = self.clone();
                next.may_kill = None;
                next.programs[who].todo.clear();
                next.goes_away(who, shape);
                nexts.push(next)
            }
        }
        nexts
    }
    /// What is wrong with an end, whatever the others can come to.
    fn is_wrong(&self) -> Option<&'static str> {
        for program in self.programs.iter().filter(|it| it.step == Step::Sleeps) {
            let (end, other) = (program.end, 1 - program.end);
            let others = self.faces[other].has_gone;
            let in_vain = match program.todo[0] {
                Read(_) => !self.halves[other].bytes.is_empty() || others,
                Write(_) => MOST - self.halves[end].bytes.len() >= SHOWS_AT || others,
                HearsOfTheEnd => others,
                WriteNow(_) | ReadNow(_) | EndSending | EndReading | Close(_) | BreakOff => {
                    return Some("it sleeps in a call that mustn't wait");
                }
            };
            if in_vain || self.faces[end].ends_waits {
                return Some("it sleeps, and there is something for it");
            }
        }
        for end in [0, 1] {
            let (face, other) = (&self.faces[end], &self.faces[1 - end]);
            if face.has_gone || !other.has_gone {
                continue;
            }
            let lost = !self.halves[end].bytes.is_empty();
            if lost && face.goes == Open {
                return Some("bytes that nobody can read haven't broken the connection");
            }
            let off = other.breaks_off;
            if off && face.goes == Open {
                return Some("it was broken off, and the other end hasn't heard of that");
            }
            if !lost && !off && (face.comes == Broken || face.goes == Broken) {
                return Some("it is broken, and everything was read");
            }
            if face.comes == Open {
                return Some("it hasn't heard of the end");
            }
        }
        None
    }
    fn end(&self) -> End {
        let programs = self.programs.iter();
        let programs = programs.map(|it| {
            let sleeps = it.step == Step::Sleeps;
            (it.said.clone(), it.got.clone(), sleeps)
        });
        let shown = [0, 1].map(|end| {
            let face = &self.faces[end];
            let bytes = self.halves[1 - end].bytes.len();
            let is_there = !face.has_gone;
            is_there.then_some((face.bytes, face.room, face.comes, face.goes, bytes))
        });
        (programs.collect(), shown)
    }
}
impl Half {
    fn puts_one(&mut self) {
        self.bytes.push(self.came);
        self.came += 1
    }
}

/// Every end that programs can come to, and what is wrong with the first bad one.
fn ends(start: &Way, shape: Shape) -> (HashSet<End>, Option<String>) {
    let (mut seen, mut todo) = (HashSet::from([start.clone()]), vec![start.clone()]);
    let (mut ends, mut bad) = (HashSet::new(), None);
    while let Some(way) = todo.pop() {
        let nexts = way.nexts(shape);
        if nexts.is_empty() {
            if let (Some(why), None) = (way.is_wrong(), &bad) {
                bad = Some(format!("{why}: {way:#?}"))
            }
            ends.insert(way.end());
        }
        for next in nexts {
            if seen.insert(next.clone()) {
                todo.push(next)
            }
        }
    }
    (ends, bad)
}
/// Why a shape isn't as good as [`Shape::Whole`], if it isn't.
fn wrong(start: &Way, shape: Shape) -> Option<String> {
    let (whole, bad) = ends(start, Shape::Whole);
    assert_eq!(bad, None, "the yardstick itself is wrong");
    let (ours, bad) = ends(start, shape);
    let other = ours.difference(&whole).next();
    bad.or_else(|| other.map(|end| format!("nobody can count on this: {end:?}")))
}

/// What one program does.
fn calls() -> Vec<Vec<Does>> {
    vec![
        vec![Write(1)],
        vec![Write(MOST + 1)],
        vec![WriteNow(1), WriteNow(1), ReadNow(1)],
        vec![Read(1), Write(1)],
        vec![Read(MOST), Read(1)],
        vec![ReadNow(1), ReadNow(1)],
        vec![EndSending, Read(1), Read(1)],
        vec![Write(1), EndSending],
        vec![EndReading, Read(1)],
        vec![HearsOfTheEnd, WriteNow(1)],
        vec![Close(true)],
        vec![BreakOff],
    ]
}
/// Two or three programs at the two ends, and so many bytes are there before.
fn starts(bytes: usize) -> Vec<(String, Way)> {
    let mut starts = vec![];
    let all = calls();
    for (n, one) in all.iter().enumerate() {
        for other in &all {
            let two: [(usize, &[Does]); 2] = [(0, one), (1, other)];
            let name = format!("{bytes} bytes, {one:?} | {other:?}");
            let way = Way::new(&two).has(0, bytes);
            starts.push((format!("{name}, a kill"), way.clone().kills(1)));
            starts.push((format!("{name}, the first stays"), way.clone().stays(0)));
            starts.push((name.clone(), way));
            // A second one at the same end as the first.
            for beside in &all[n..] {
                let three: [(usize, &[Does]); 3] = [(0, one), (0, beside), (1, other)];
                let name = format!("{name} | beside the first {beside:?}");
                starts.push((name, Way::new(&three).has(1, bytes)))
            }
        }
    }
    starts
}

/// Each start with so many bytes.
fn all_are_as_good(bytes: usize) {
    let all = starts(bytes);
    println!("{} starts", all.len());
    for (name, start) in &all {
        assert_eq!(wrong(start, Shape::Ours), None, "{name}")
    }
    assert!(all.len() > 1_000, "only {} starts", all.len())
}
/// No mistake: it tries the sketch in this file, which has none planted. The last test here has the wrong shapes. The same for the next two.
#[test]
fn nothing_is_there_at_first() {
    all_are_as_good(0)
}
/// No mistake: as above.
#[test]
fn a_byte_is_there_at_first() {
    all_are_as_good(1)
}
/// No mistake: as above.
#[test]
fn one_direction_is_full_at_first() {
    all_are_as_good(MOST)
}
/// One program reads, another one closes the number that both have, and the other end sends a byte and then waits for the end. What the reader and the
/// other end can come to.
fn a_close_beside_a_read(ends_waits: bool) -> HashSet<(Said, Said)> {
    let (reads, closes) = ([Read(1)], [Close(ends_waits)]);
    let start = Way::new(&[(0, &reads), (0, &closes), (1, &[Write(1), HearsOfTheEnd])]);
    assert_eq!(wrong(&start, Shape::Ours), None);
    let (ends, _) = ends(&start, Shape::Ours);
    let said = ends.iter().map(|(programs, _)| {
        let wrote = programs[2].0[0];
        // If the reader has been sent away before, the connection is broken already.
        let was_late = ends_waits && wrote == Said::IsBroken;
        assert!(was_late || wrote == Said::Moved(1), "{wrote:?}");
        (programs[0].0[0], programs[2].0[1])
    });
    said.collect()
}
/// No mistake: the last test here has the shape in which the close forgets who sleeps.
#[test]
fn a_call_has_the_socket_too() {
    // As on Linux. The reader gets its byte, whenever the close came. Only then the other end hears of the end, and a clean one.
    let clean = Said::Sees(Ended, Open);
    assert_eq!(
        a_close_beside_a_read(false),
        HashSet::from([(Said::Moved(1), clean)])
    );
    // As on Windows. Either it gets the byte, or it is sent away. Then nobody has read the byte, and the other end hears of a break.
    let said = a_close_beside_a_read(true);
    let breaks = Said::Sees(Broken, Broken);
    assert!(said.contains(&(Said::Moved(1), clean)), "{said:?}");
    assert!(said.contains(&(Said::Closed, breaks)), "{said:?}");
    for (reader, other) in said {
        let is_broken = matches!(other, Said::Sees(_, Broken));
        assert_eq!(reader == Said::Closed, is_broken, "{reader:?} {other:?}")
    }
}
/// No mistake: these shapes are the mistakes, and it notices each of them.
#[test]
fn other_shapes_are_found_out() {
    for shape in [
        Shape::ACloseDoesntLook,
        Shape::AWriterDoesntSeeThatTheReaderHasGone,
        Shape::ABreakReachesOneDirection,
        Shape::ABreakIsTwoHolds,
        Shape::AShutdownTakesNoTurn,
        Shape::ACloseForgetsWhoSleeps,
        Shape::TheEndHidesTheBytes,
        Shape::ABreakAfterTheEndCounts,
        Shape::ABreakOffIsItsOwn,
        Shape::TheOtherEndHearsFirst,
        Shape::AWriterBreaksOnlyItsOwn,
        Shape::WhoeverIsSentAwayLeavesInSilence,
    ] {
        let found = (starts(0).into_iter().chain(starts(MOST)))
            .find_map(|(name, start)| wrong(&start, shape).map(|why| (name, why)));
        let (name, why) = found.unwrap_or_else(|| panic!("nobody notices {shape:?}"));
        let why = why.lines().next().unwrap_or_default().to_owned();
        println!("{shape:?}: {name}\n    {why}")
    }
}

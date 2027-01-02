//! Files on their way through a pair of Unix sockets, as a sketch before the code: `NETWORK.md`, section 13, has the page.
//!
//! One step is one lock hold, or one count that goes up or down. As in `way_sketch.rs`, the search through all states is complete.
//!
//! **What must hold, once nobody does anything any more:**
//!
//! - A file is open exactly if some program can come to it: it has it, or it can still read it out of an end that it can come to.
//! - Files are in a list exactly as long as nobody has read the bytes that they came with.
//! - An end says that others are on their way to it, or that it's on its way itself, exactly as often as that is so.
//!
//! **Who does what.** Somebody who sends has the turn of that direction. Once there is room it marks the ends, puts bytes in, and then the files into the
//! list. All of this is in its turn, so a reader finds both or nothing. An end that goes has no turn, because it mustn't sleep. But the list has a lock of
//! its own, and says itself that it's over, in the hold in which the first files are taken out. Nobody puts any in after that. Whoever has taken files out
//! of a list takes back their marks and lets go of them, and nobody else does.
use std::{collections::HashSet, mem::replace};

/// Ends 0 and 1 are a pair, and so are 2 and 3. Then there is an ordinary file, which holds no others.
const FILE: usize = 4;
const THINGS: usize = 5;
fn other(end: usize) -> usize {
    end ^ 1
}
fn is_an_end(thing: usize) -> bool {
    thing != FILE
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Ours,
    /// An end goes, takes the files out, and doesn't say that nobody will do that again.
    AListForgetsThatItIsOver,
    /// The files go into the list once the turn is over.
    TheFilesComeAfterTheTurn,
    /// No byte finds room, and the marks stay.
    NoRoomKeepsItsMarks,
    /// The list is over, and the marks of a message that has come too late stay.
    ALateOneKeepsItsMarks,
    /// Nobody says at the reader's end that others are on their way to it.
    OnlyWhoIsSentIsMarked,
    /// Nobody says at an end that it is on its way.
    OnlyTheReaderIsMarked,
    /// It looks at the marks in one hold, and makes them in another one.
    ALookIsNoMark,
    /// The files are in the list before the marks are made.
    MarksComeLate,
    /// A send is refused at one end, and the marks that it has made before stay.
    ARefusedSendKeepsItsMarks,
    /// An end goes, and lets go of its files without a word to their marks.
    AnEndThatGoesForgetsTheMarks,
}

/// What an end is for others on their way. It is never two of these at once, so nothing lies more than one deep.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum Mark {
    #[default]
    Free,
    /// So many messages with ends in them are on their way to it.
    Receives(u8),
    OnItsWay(u8),
}
impl Mark {
    fn with_one_more(self, is_sent: bool) -> Option<Mark> {
        match (self, is_sent) {
            (Mark::Free, true) => Some(Mark::OnItsWay(1)),
            (Mark::Free, false) => Some(Mark::Receives(1)),
            (Mark::OnItsWay(n), true) => Some(Mark::OnItsWay(n + 1)),
            (Mark::Receives(n), false) => Some(Mark::Receives(n + 1)),
            (Mark::OnItsWay(_), false) | (Mark::Receives(_), true) => None,
        }
    }
    fn with_one_less(self) -> Mark {
        match self {
            Mark::Free => Mark::Free,
            Mark::Receives(1) | Mark::OnItsWay(1) => Mark::Free,
            Mark::Receives(n) => Mark::Receives(n - 1),
            Mark::OnItsWay(n) => Mark::OnItsWay(n - 1),
        }
    }
}
type Files = Vec<usize>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Does {
    /// Through this end, and the other one of its pair gets it.
    Send(usize, Files),
    /// The same, and no byte finds room.
    SendInVain(usize, Files),
    /// A message, if there is one. What came with it is this program's from then on, and it closes that after everything else.
    Read(usize),
    Close(usize),
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Step {
    Begins,
    /// All of these are in the turn of whoever sends. It has looked for room before, so a wait comes before any mark.
    Marks(usize),
    /// Only in [`Shape::ALookIsNoMark`].
    MarksAfterItsLook(usize),
    /// Bytes go in, and then their files into the list.
    PutsThemIn,
    /// Only in [`Shape::TheFilesComeAfterTheTurn`].
    PutsThemInLate,
    /// So many marks are still to be taken back, and then it's over.
    TakesBack(usize),
    /// A reader has the turn.
    Takes,
}
/// What is left to do after a last count, by whoever had it. Nobody waits for this.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Rest {
    LetsGo(usize),
    /// The first time it also says that the list is over.
    TakesOneOut(usize),
    /// The ends of a message that has been taken out of the list of that end, so many of them.
    TakesBack(usize, Files, usize),
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Program {
    todo: Vec<Does>,
    step: Step,
    /// The last one comes first.
    rest: Vec<Rest>,
    /// What it has open.
    has: Files,
    was_refused: bool,
    /// Its message, in the call that goes on.
    has_put_them_in: bool,
}
/// How somebody finds its own files again.
type Name = (usize, usize);
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct End {
    mark: Mark,
    /// The list says that nobody reads here any more.
    is_over: bool,
    /// The turn of what comes here.
    turn: Option<usize>,
    /// For each message with bytes that nobody has read: who sent it.
    bytes: Vec<Name>,
    files: Vec<(Name, Files)>,
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct All {
    ends: [End; FILE],
    /// How many have each thing open: programs, calls and lists.
    counts: [usize; THINGS],
    programs: Vec<Program>,
}
impl All {
    fn new(programs: &[(&[usize], &[Does])]) -> All {
        let mut counts = [0; THINGS];
        for thing in programs.iter().flat_map(|(has, _)| has.iter()) {
            counts[*thing] += 1
        }
        let programs = programs.iter().map(|(has, todo)| Program {
            todo: todo.to_vec(),
            step: Step::Begins,
            rest: vec![],
            has: has.to_vec(),
            was_refused: false,
            has_put_them_in: false,
        });
        All {
            ends: Default::default(),
            counts,
            programs: programs.collect(),
        }
    }
    /// The ends whose marks a message changes: first the one that gets it, and then each end that is in it.
    fn marked(to: usize, files: &[usize]) -> Files {
        let ends: Files = files.iter().copied().filter(|it| is_an_end(*it)).collect();
        if ends.is_empty() {
            return ends;
        }
        [to].into_iter().chain(ends).collect()
    }
    fn is_marked(nth: usize, shape: Shape) -> bool {
        match shape {
            Shape::OnlyWhoIsSentIsMarked => nth > 0,
            Shape::OnlyTheReaderIsMarked => nth == 0,
            Shape::Ours
            | Shape::AListForgetsThatItIsOver
            | Shape::TheFilesComeAfterTheTurn
            | Shape::NoRoomKeepsItsMarks
            | Shape::ALateOneKeepsItsMarks
            | Shape::ALookIsNoMark
            | Shape::MarksComeLate
            | Shape::ARefusedSendKeepsItsMarks
            | Shape::AnEndThatGoesForgetsTheMarks => true,
        }
    }
    fn takes_back(&mut self, end: usize, nth: usize, shape: Shape) {
        if Self::is_marked(nth, shape) {
            self.ends[end].mark = self.ends[end].mark.with_one_less()
        }
    }
    fn can_go(&self, who: usize) -> bool {
        let program = &self.programs[who];
        if !program.rest.is_empty() {
            return true;
        }
        match (&program.step, program.todo.first()) {
            (Step::Begins, None) => false,
            (Step::Begins, Some(Does::Send(by, _) | Does::SendInVain(by, _))) => {
                self.ends[other(*by)].turn.is_none()
            }
            (Step::Begins, Some(Does::Read(at))) => self.ends[*at].turn.is_none(),
            (Step::Begins, Some(Does::Close(_))) => true,
            (
                Step::Marks(_)
                | Step::MarksAfterItsLook(_)
                | Step::PutsThemIn
                | Step::PutsThemInLate
                | Step::TakesBack(_)
                | Step::Takes,
                _,
            ) => true,
        }
    }
    fn is_over(&mut self, who: usize) {
        let program = &mut self.programs[who];
        program.todo.remove(0);
        program.step = Step::Begins
    }
    /// One step of whoever has let go of something, after its call or in the middle of it.
    fn rests(&mut self, who: usize, rest: Rest, shape: Shape) {
        let mut more = vec![];
        match rest {
            Rest::LetsGo(thing) => {
                self.counts[thing] -= 1;
                if self.counts[thing] == 0 && is_an_end(thing) {
                    more.push(Rest::TakesOneOut(thing))
                }
            }
            Rest::TakesOneOut(end) => {
                self.ends[end].is_over = shape != Shape::AListForgetsThatItIsOver;
                let files = &mut self.ends[end].files;
                if !files.is_empty() {
                    let (_, files) = files.remove(0);
                    let many = Self::marked(end, &files).len();
                    more.push(Rest::TakesOneOut(end));
                    more.extend(files.iter().map(|file| Rest::LetsGo(*file)));
                    if shape != Shape::AnEndThatGoesForgetsTheMarks && many > 0 {
                        more.push(Rest::TakesBack(end, files, many))
                    }
                }
            }
            Rest::TakesBack(end, files, many) => {
                let nth = many - 1;
                self.takes_back(Self::marked(end, &files)[nth], nth, shape);
                if nth > 0 {
                    more.push(Rest::TakesBack(end, files, nth))
                }
            }
        }
        self.programs[who].rest.extend(more)
    }
    fn goes(&mut self, who: usize, shape: Shape) {
        if let Some(rest) = self.programs[who].rest.pop() {
            return self.rests(who, rest, shape);
        }
        let program = self.programs[who].clone();
        let does = program.todo[0].clone();
        match does {
            Does::Close(thing) => {
                let has = &mut self.programs[who].has;
                // Perhaps it has never got that one.
                if let Some(nth) = has.iter().position(|it| *it == thing) {
                    has.remove(nth);
                    self.programs[who].rest.push(Rest::LetsGo(thing))
                }
                self.is_over(who)
            }
            Does::Read(at) => self.reads(who, at, &program.step),
            Does::Send(by, files) => self.sends(who, &program, (by, files), true, shape),
            Does::SendInVain(by, files) => self.sends(who, &program, (by, files), false, shape),
        }
    }
    fn reads(&mut self, who: usize, at: usize, step: &Step) {
        if *step == Step::Begins {
            self.ends[at].turn = Some(who);
            self.programs[who].step = Step::Takes;
            return;
        }
        let end = &mut self.ends[at];
        end.turn = None;
        if !end.bytes.is_empty() {
            let name = end.bytes.remove(0);
            if let Some(nth) = end.files.iter().position(|(its, _)| *its == name) {
                let (_, files) = end.files.remove(nth);
                let many = Self::marked(at, &files).len();
                let program = &mut self.programs[who];
                // From here on it has them, and the marks go in steps of their own. So somebody may be refused who wouldn't be a moment later.
                program.has.extend(&files);
                program
                    .todo
                    .extend(files.iter().map(|file| Does::Close(*file)));
                if many > 0 {
                    program.rest.push(Rest::TakesBack(at, files, many))
                }
            }
        }
        self.is_over(who)
    }
    fn sends(
        &mut self,
        who: usize,
        program: &Program,
        (by, files): (usize, Files),
        finds_room: bool,
        shape: Shape,
    ) {
        let to = other(by);
        let marked = Self::marked(to, &files);
        let name = (who, program.todo.len());
        let many = marked.len();
        let next = match program.step {
            Step::Begins => {
                // The call has all of them as long as it goes on, whatever closes beside it.
                for thing in files.iter().chain([&by]) {
                    self.counts[*thing] += 1
                }
                self.ends[to].turn = Some(who);
                if shape == Shape::MarksComeLate {
                    Step::PutsThemIn
                } else {
                    Step::Marks(0)
                }
            }
            Step::Marks(nth) => match marked.get(nth) {
                None if shape == Shape::MarksComeLate => Step::TakesBack(0),
                None => Step::PutsThemIn,
                Some(_) if !Self::is_marked(nth, shape) => Step::Marks(nth + 1),
                Some(end) => match self.ends[*end].mark.with_one_more(nth > 0) {
                    Some(_) if shape == Shape::ALookIsNoMark => Step::MarksAfterItsLook(nth),
                    Some(mark) => {
                        self.ends[*end].mark = mark;
                        Step::Marks(nth + 1)
                    }
                    None => {
                        self.programs[who].was_refused = true;
                        let many = if shape == Shape::ARefusedSendKeepsItsMarks {
                            0
                        } else {
                            nth
                        };
                        Step::TakesBack(many)
                    }
                },
            },
            Step::MarksAfterItsLook(nth) => {
                let end = &mut self.ends[marked[nth]];
                end.mark = end.mark.with_one_more(nth > 0).unwrap_or(end.mark);
                Step::Marks(nth + 1)
            }
            Step::PutsThemIn if !finds_room && shape == Shape::NoRoomKeepsItsMarks => {
                Step::TakesBack(0)
            }
            Step::PutsThemIn if !finds_room => Step::TakesBack(many),
            Step::PutsThemIn => {
                self.ends[to].bytes.push(name);
                if shape == Shape::TheFilesComeAfterTheTurn {
                    self.ends[to].turn = None;
                    Step::PutsThemInLate
                } else {
                    self.puts_them_in(who, (to, name, &files), many, shape)
                }
            }
            Step::PutsThemInLate => self.puts_them_in(who, (to, name, &files), many, shape),
            Step::TakesBack(0) => {
                if self.ends[to].turn == Some(who) {
                    self.ends[to].turn = None
                }
                let program = &mut self.programs[who];
                let files = if replace(&mut program.has_put_them_in, false) {
                    vec![]
                } else {
                    files
                };
                let all = files.iter().chain([&by]);
                program.rest.extend(all.map(|it| Rest::LetsGo(*it)));
                return self.is_over(who);
            }
            Step::TakesBack(many) => {
                self.takes_back(marked[many - 1], many - 1, shape);
                Step::TakesBack(many - 1)
            }
            Step::Takes => unreachable!("only a reader takes"),
        };
        self.programs[who].step = next
    }
    /// One hold of the list. What the call has open is the list's from then on.
    fn puts_them_in(
        &mut self,
        who: usize,
        (to, name, files): (usize, Name, &Files),
        many: usize,
        shape: Shape,
    ) -> Step {
        if self.ends[to].is_over {
            let many = if shape == Shape::ALateOneKeepsItsMarks {
                0
            } else {
                many
            };
            return Step::TakesBack(many);
        }
        if !files.is_empty() {
            self.ends[to].files.push((name, files.clone()));
            self.programs[who].has_put_them_in = true
        }
        if shape == Shape::MarksComeLate {
            Step::Marks(0)
        } else {
            Step::TakesBack(0)
        }
    }
    /// All that some program can come to.
    fn in_reach(&self) -> HashSet<usize> {
        let mut todo: Files = self.programs.iter().flat_map(|it| it.has.clone()).collect();
        let mut found = HashSet::new();
        while let Some(thing) = todo.pop() {
            if found.insert(thing) && is_an_end(thing) {
                todo.extend(self.ends[thing].files.iter().flat_map(|(_, files)| files))
            }
        }
        found
    }
    fn is_wrong(&self) -> Option<&'static str> {
        let in_reach = self.in_reach();
        for thing in 0..THINGS {
            match (self.counts[thing] > 0, in_reach.contains(&thing)) {
                (true, false) => return Some("it stays open, and nobody can come to it"),
                (false, true) => return Some("it has closed under somebody who can come to it"),
                (true, true) | (false, false) => {}
            }
        }
        for end in 0..FILE {
            let all = self.ends.iter().flat_map(|its| &its.files);
            let sent: usize = all
                .map(|(_, files)| files.iter().filter(|it| **it == end).count())
                .sum();
            let here = self.ends[end].files.iter();
            let here = here.filter(|(_, files)| files.iter().any(|it| is_an_end(*it)));
            let is_marked = match self.ends[end].mark {
                Mark::Free => (0, 0),
                Mark::Receives(n) => (0, n.into()),
                Mark::OnItsWay(n) => (n.into(), 0),
            };
            if (sent, here.count()) != is_marked {
                return Some("its mark isn't what is on its way");
            }
            let End { bytes, files, .. } = &self.ends[end];
            if files.iter().any(|(name, _)| !bytes.contains(name)) {
                return Some("files wait here, and somebody has read their bytes");
            }
        }
        None
    }
}

/// Every end that the programs can come to, and what is wrong with the first bad one.
fn ends(start: &All, shape: Shape) -> (Vec<All>, Option<String>) {
    let (mut seen, mut todo) = (HashSet::from([start.clone()]), vec![start.clone()]);
    let (mut ends, mut bad) = (vec![], None);
    while let Some(all) = todo.pop() {
        let can: Vec<usize> = (0..all.programs.len())
            .filter(|who| all.can_go(*who))
            .collect();
        if can.is_empty() {
            let sleeps = all.programs.iter().any(|it| !it.todo.is_empty());
            let why = sleeps.then_some("somebody waits for ever");
            if let (Some(why), None) = (why.or(all.is_wrong()), &bad) {
                bad = Some(format!("{why}: {all:#?}"))
            }
            ends.push(all.clone())
        }
        for who in can {
            let mut next = all.clone();
            next.goes(who, shape);
            if seen.insert(next.clone()) {
                todo.push(next)
            }
        }
    }
    (ends, bad)
}
use Does::{Close, Read, Send, SendInVain};

fn starts() -> Vec<(&'static str, All)> {
    vec![
        (
            "a send beside a reader's end that goes",
            All::new(&[
                (&[0, FILE], &[Send(0, vec![FILE]), Close(FILE), Close(0)]),
                (&[1], &[Close(1)]),
            ]),
        ),
        (
            "two sends, a read and a close",
            All::new(&[
                (&[0, FILE], &[Send(0, vec![FILE]), Close(FILE), Close(0)]),
                (&[0, FILE], &[Send(0, vec![FILE]), Close(0), Close(FILE)]),
                (&[1], &[Read(1), Close(1)]),
            ]),
        ),
        (
            "a send that finds no room",
            All::new(&[
                (&[0, FILE], &[SendInVain(0, vec![FILE]), Close(FILE)]),
                (&[1], &[Read(1), Close(1)]),
            ]),
        ),
        (
            "an end that finds no room",
            All::new(&[
                (&[0, 2], &[SendInVain(0, vec![2]), Close(2)]),
                (&[1, 3], &[Read(1), Close(1), Close(3)]),
            ]),
        ),
        (
            "an end goes through its own pair",
            All::new(&[
                (&[0, 1], &[Send(0, vec![1]), Close(1), Close(0)]),
                (&[0], &[Send(0, vec![0]), Close(0)]),
            ]),
        ),
        (
            "two sends that would make a ring together",
            All::new(&[
                (&[0, 3], &[Send(0, vec![3]), Close(3), Close(0)]),
                (&[2, 1], &[Send(2, vec![1]), Close(1), Close(2)]),
            ]),
        ),
        (
            "the same, and somebody reads at one of them",
            All::new(&[
                (&[0, 3], &[Send(0, vec![3]), Close(3), Close(0)]),
                (&[2, 1], &[Send(2, vec![1]), Close(2)]),
                (&[1], &[Read(1), Close(1)]),
            ]),
        ),
        (
            "an end that is on its way has a file that is on its way",
            All::new(&[
                (&[0, 3], &[Send(0, vec![3]), Close(3), Close(0)]),
                (&[2, FILE], &[Send(2, vec![FILE]), Close(FILE), Close(2)]),
                (&[1], &[Close(1)]),
            ]),
        ),
        (
            "two of the same end in one message",
            All::new(&[
                (&[0, 2], &[Send(0, vec![2, 2]), Close(2), Close(0)]),
                (&[1, 3], &[Read(1), Close(1), Close(3)]),
            ]),
        ),
    ]
}
/// What nginx does. The master has an end of each pair and gives the first worker its end of the second one. Then it writes to both.
fn nginx() -> All {
    All::new(&[
        (
            &[0, 2],
            &[
                Send(0, vec![2]),
                Send(2, vec![0]),
                Send(0, vec![]),
                Close(0),
                Close(2),
            ],
        ),
        (&[1], &[Read(1), Read(1), Close(1)]),
        (&[3], &[Read(3), Close(3)]),
    ])
}
/// No mistake: it tries the sketch in this file, which has none planted. The last test here has the wrong shapes. The same for the next two.
#[test]
fn a_file_on_its_way_is_never_lost_and_never_left() {
    for (name, start) in starts() {
        let (ends, bad) = ends(&start, Shape::Ours);
        println!("{name}: {} ends", ends.len());
        assert_eq!(bad, None, "{name}")
    }
}
/// No mistake: as above.
#[test]
fn of_two_that_would_make_a_ring_at_most_one_gets_through() {
    let starts = starts();
    let (_, ring) = (starts.iter())
        .find(|(name, _)| *name == "two sends that would make a ring together")
        .expect("it's in the list");
    let (ends, _) = ends(ring, Shape::Ours);
    let refused = |all: &All| all.programs.iter().filter(|it| it.was_refused).count();
    let many: HashSet<usize> = ends.iter().map(refused).collect();
    // One has read, or gone, before the other one sends. Or the two meet, and one of them is refused, or both are.
    assert!(
        many.contains(&1),
        "{many:?}: nobody has ever met the other one"
    );
}
/// No mistake: as above.
#[test]
fn nginx_is_never_refused() {
    let (ends, bad) = ends(&nginx(), Shape::Ours);
    assert_eq!(bad, None);
    assert!(!ends.is_empty());
    for all in &ends {
        assert!(!all.programs[0].was_refused, "{all:#?}")
    }
}
/// No mistake: these shapes are the mistakes, and it notices each of them.
#[test]
fn other_shapes_lose_files_or_leave_them() {
    for shape in [
        Shape::AListForgetsThatItIsOver,
        Shape::TheFilesComeAfterTheTurn,
        Shape::NoRoomKeepsItsMarks,
        Shape::ALateOneKeepsItsMarks,
        Shape::OnlyWhoIsSentIsMarked,
        Shape::OnlyTheReaderIsMarked,
        Shape::ALookIsNoMark,
        Shape::MarksComeLate,
        Shape::ARefusedSendKeepsItsMarks,
        Shape::AnEndThatGoesForgetsTheMarks,
    ] {
        let found = (starts().into_iter())
            .find_map(|(name, start)| ends(&start, shape).1.map(|why| (name, why)));
        let (name, why) = found.unwrap_or_else(|| panic!("nobody notices {shape:?}"));
        let why = why.lines().next().unwrap_or_default().to_owned();
        println!("{shape:?}: {name}\n    {why}")
    }
}

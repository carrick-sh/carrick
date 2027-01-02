//! The protocol of datagrams as a sketch, before its code: sockets that share a port, messages on their way, and every order in which a few programs can
//! use them. `docs/design/DATAGRAMS.md` has the rules.
//!
//! One step is one lock hold, or one copy. What happens inside a hold nobody sees, so this needs no model of memory, and a search through all states is
//! complete. The gates, the turns and the lines have their models in `carrick-sync` and `carrick-kernel`.
//!
//! **What must hold:**
//!
//! - Each end that programs can come to is one that they can come to with [`Shape::Whole`]. There each call is over at once, but for its sleep.
//! - A send has three such moments: as it begins it hears of an error from before, then it goes to somebody or finds nobody, and that error is there
//!   before it returns. So two threads that send by one socket may both find nobody.
//! - A message is lost only if its inbox is full, or if the sockets at its address have changed twice under its send. [`Shape::Whole`] does the same.
//! - Whoever sleeps at the end has nothing to wake for, and a face says what its inbox has.
//! - A message counts as long as anybody has it: a send, an inbox, or whoever reads or peeks.
//!
//! The other [shapes](Shape) are mistakes. The model has to find each of them.
//!
//! **Three places, each with a short lock of its own.** The table has the claims and the places. An inbox has its messages, whom it takes them from,
//! whether it's over, and the error that nobody has been told. A face has a copy of what its inbox says, for whoever watches. Nobody has two of the locks
//! at once, so what a send finds in the table may be out of date at the inbox, and the words of an inbox may come to its face in the wrong order.
//!
//! **Why the error is in the inbox and not only at the face:** a read hears of an error before any message. So one hold has to decide between the error, a
//! message and a sleep.
use std::collections::HashSet;

/// So many messages fit into an inbox.
const MOST: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// As if each call took no time. That's what programs can count on.
    Whole,
    /// Ours.
    Ours,
    /// A connect leaves its old place in one hold and takes the new one in the next.
    AConnectIsTwoHolds,
    /// A connect gives its claim back, and whoever lets nobody pass gets in beside it.
    AConnectLetsGoOfItsClaim,
    /// A connect tells the inbox first and the table after that.
    AConnectTellsTheInboxFirst,
    /// An inbox takes what anybody sends, whomever its socket is connected to.
    AStrangerGetsIn,
    /// An inbox that is over, or takes only somebody else's, means that nobody is there.
    OneLookIsEnough,
    /// The same, after the second look.
    TheSecondLookSaysNobody,
    /// A close ends the inbox first and leaves the table after that.
    ACloseLeavesTheTableLast,
    /// An inbox that is over still takes a message.
    AClosedInboxTakesOneMore,
    /// The socket that came first gets the messages.
    TheOldestGetsIt,
    /// One for all addresses comes before the one with the very address.
    AllAddressesComeFirst,
    /// A full inbox takes one more.
    AFullInboxTakesOneMore,
    /// A face takes each word for a new one.
    AFaceTakesAnOldWord,
    /// A send puts the message in and tells nobody.
    ASendTellsNobody,
    /// Nobody tells whoever sleeps that there was an error.
    AnErrorWakesNobody,
    /// Whoever comes to the front of the line sleeps without a look.
    TheNextOneDoesntLook,
    /// An error is still there once it has been told.
    AnErrorIsToldTwice,
    /// Whoever hears of an error gets the message with it, and it's gone.
    AnErrorTakesAMessage,
    /// A message counts no more once it's taken out, although somebody still peeks at it.
    ATakenOneCountsNoMore,
    /// Whoever peeks says that the message is gone.
    APeekLetsGoOfTheShare,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum At {
    One,
    All,
}
/// Which port. Sockets 0, 1 and 4 share the first one, and each of the others has its own.
type Port = usize;
type Socket = usize;
/// Who has sent it, and which one of theirs it is.
type Message = (Socket, u8);

/// One call. Each names the socket that it's at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Does {
    Send(Socket, Port),
    /// It waits until there is one.
    Receive(Socket),
    /// It looks at the first one and leaves it there.
    Peek(Socket),
    /// It waits until the face shows something, and takes nothing.
    Watch(Socket),
    Connect(Socket, Option<Socket>),
    /// With `true` it lets others pass who do the same.
    Bind(Socket, At, bool),
    /// Nobody else has the socket any more.
    Close(Socket),
}
use Does::*;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Said {
    Went,
    Lost,
    NobodyIsThere,
    /// That an earlier one found nobody.
    AnError,
    Got(Message),
    Nothing,
    Sees(There),
    Done,
    Refused,
}
/// What an inbox has for whoever looks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct There {
    message: bool,
    error: bool,
}
impl There {
    fn something(self) -> bool {
        self.message || self.error
    }
}
/// What an inbox says after one of its holds, and how often it had changed by then.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct Word {
    there: There,
    change: u8,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Inbox {
    messages: Vec<Message>,
    /// `None` is everybody.
    only: Option<Socket>,
    is_over: bool,
    error: bool,
    change: u8,
}
impl Inbox {
    fn says(&mut self) -> Word {
        self.change += 1;
        self.now()
    }
    fn now(&self) -> Word {
        let there = There {
            message: !self.messages.is_empty(),
            error: self.error,
        };
        Word {
            there,
            change: self.change,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Claim {
    who: Socket,
    port: Port,
    at: At,
    lets: bool,
}
/// Whom a message goes to that is for this port: `None` is anybody's message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Place {
    who: Socket,
    port: Port,
    at: At,
    from: Option<Socket>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Table {
    claims: Vec<Claim>,
    /// The newest is the last one.
    places: Vec<Place>,
}
impl Table {
    fn finds(&self, port: Port, from: Socket, shape: Shape) -> Option<Socket> {
        let mut order = [(At::One, Some(from)), (At::One, None), (At::All, None)];
        if shape == Shape::AllAddressesComeFirst {
            order.reverse()
        }
        order.iter().find_map(|(at, from)| {
            let fits = |it: &&Place| (it.port, it.at, it.from) == (port, *at, *from);
            let found = if shape == Shape::TheOldestGetsIt {
                self.places.iter().find(fits)
            } else {
                self.places.iter().rev().find(fits)
            };
            found.map(|it| it.who)
        })
    }
    fn binds(&mut self, (who, port): (Socket, Port), at: At, lets: bool) -> bool {
        let meets = self.claims.iter().filter(|it| it.port == port);
        let mut meets = meets.filter(|it| it.who != who);
        if meets.any(|it| !(it.lets && lets)) {
            return false;
        }
        self.claims.push(Claim {
            who,
            port,
            at,
            lets,
        });
        self.places.push(Place {
            who,
            port,
            at,
            from: None,
        });
        true
    }
    /// Where a socket with this claim stands. One that is connected has an address of its own.
    fn place_of(&self, who: Socket, from: Option<Socket>) -> Option<Place> {
        let claim = self.claims.iter().find(|it| it.who == who)?;
        let at = if from.is_some() { At::One } else { claim.at };
        Some(Place {
            who,
            port: claim.port,
            at,
            from,
        })
    }
    fn leaves(&mut self, who: Socket) {
        self.places.retain(|it| it.who != who)
    }
}

/// Where a call is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Step {
    Begins,
    /// The send looks at the table, for the first or the second time.
    Looks(u8),
    /// And then at the inbox that it has found.
    Enters(u8, Socket),
    /// Nobody was there, and its own inbox hears of that.
    TellsItself,
    /// A word comes to this face, and then the call has this to say.
    Shows(Socket, Word, Said),
    /// It has the message, and copies it. Nobody can see whether it has done so but for the count.
    Copies(Message),
    /// It stands in the line, behind somebody else.
    InLine,
    /// Nothing was there at this change.
    Sleeps(u8),
    /// The second half of a connect or a close.
    SecondHalf,
    /// Only in [`Shape::AConnectIsTwoHolds`].
    TakesItsPlace,
    Gone,
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Program {
    todo: Vec<Does>,
    step: Step,
    /// What the call has in its hands.
    has: Option<Message>,
    said: Vec<Said>,
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Net {
    table: Table,
    inboxes: Vec<Inbox>,
    faces: Vec<Word>,
    /// Who reads at each socket, first come, first served.
    lines: Vec<Vec<usize>>,
    /// So many messages each socket has sent, so that each has a name.
    sent: Vec<u8>,
    /// What the container counts.
    counted: usize,
    programs: Vec<Program>,
    /// The sockets at an address may change so often in all.
    changes: usize,
}
const SOCKETS: usize = 5;
fn port_of(socket: Socket) -> Port {
    match socket {
        0 | 1 | 4 => 0,
        other => other,
    }
}
/// What somebody can tell afterwards: what each call has said and whether the last one sleeps, and of each socket what is left.
type End = (Vec<(Vec<Said>, bool)>, Vec<(Vec<Message>, bool)>);

impl Net {
    /// These are bound before, the oldest first. The two senders always are.
    fn new(bound: &[(Socket, At, bool)], programs: &[&[Does]]) -> Net {
        let mut table = Table::default();
        for (who, at, lets) in [(2, At::One, false), (3, At::One, false)]
            .iter()
            .chain(bound)
        {
            assert!(table.binds((*who, port_of(*who)), *at, *lets), "a start")
        }
        let calls = programs.iter().flat_map(|todo| todo.iter());
        let changes = calls.filter(|does| matches!(does, Connect(..) | Close(_)));
        Net {
            table,
            inboxes: vec![Inbox::default(); SOCKETS],
            faces: vec![Word::default(); SOCKETS],
            lines: vec![vec![]; SOCKETS],
            sent: vec![0; SOCKETS],
            counted: 0,
            changes: changes.count(),
            programs: programs
                .iter()
                .map(|todo| Program {
                    todo: todo.to_vec(),
                    step: Step::Begins,
                    has: None,
                    said: vec![],
                })
                .collect(),
        }
    }
    fn can_go(&self, who: usize) -> bool {
        let program = &self.programs[who];
        match (program.step, program.todo.first()) {
            (Step::Gone, _) => false,
            (Step::InLine, Some(Receive(at))) => self.lines[*at].first() == Some(&who),
            (Step::Sleeps(seen), Some(Receive(at))) => {
                let face = self.faces[*at];
                face.change > seen && face.there.something()
            }
            (Step::Sleeps(_), Some(Watch(at))) => self.faces[*at].there.something(),
            _ => true,
        }
    }
    /// It's in the middle of something that is one step for everybody else.
    fn is_inside(&self, who: usize) -> bool {
        match self.programs[who].step {
            Step::Begins | Step::InLine | Step::Sleeps(_) | Step::Gone => false,
            // Two threads may send by one socket. Both have begun before one of them finds nobody, and then both hear that.
            Step::Looks(1) | Step::TellsItself => false,
            Step::Looks(_)
            | Step::Enters(..)
            | Step::Shows(..)
            | Step::Copies(_)
            | Step::SecondHalf
            | Step::TakesItsPlace => true,
        }
    }
    /// A call is over.
    fn says(&mut self, who: usize, said: Said) {
        let program = &mut self.programs[who];
        let does = program.todo.remove(0);
        program.said.push(said);
        program.step = Step::Begins;
        if let Receive(at) = does {
            self.lines[at].retain(|it| *it != who)
        }
        self.lets_go(who)
    }
    fn is_somewhere(&self, message: Message) -> bool {
        let in_an_inbox = |it: &Inbox| it.messages.contains(&message);
        self.inboxes.iter().any(in_an_inbox)
            || self.programs.iter().any(|it| it.has == Some(message))
    }
    /// The call has nothing in its hands any more. The last one who has a message gives its share back.
    fn lets_go(&mut self, who: usize) {
        if let Some(message) = self.programs[who].has.take()
            && !self.is_somewhere(message)
        {
            self.counted = self.counted.wrapping_sub(1)
        }
    }
    /// An error, or the first message, or nothing: one hold.
    fn takes(&mut self, who: usize, at: Socket, shape: Shape) -> Option<Step> {
        let inbox = &mut self.inboxes[at];
        if inbox.error {
            inbox.error = shape == Shape::AnErrorIsToldTwice && inbox.change < 6;
            if shape == Shape::AnErrorTakesAMessage && !inbox.messages.is_empty() {
                self.programs[who].has = Some(inbox.messages.remove(0))
            }
            return Some(Step::Shows(at, inbox.says(), Said::AnError));
        }
        if inbox.messages.is_empty() {
            return None;
        }
        let message = inbox.messages.remove(0);
        self.programs[who].has = Some(message);
        if shape == Shape::ATakenOneCountsNoMore {
            self.counted = self.counted.wrapping_sub(1)
        }
        Some(Step::Shows(at, inbox.says(), Said::Got(message)))
    }
    /// Its next hold.
    fn goes(&mut self, who: usize, shape: Shape) {
        let Some(does) = self.programs[who].todo.first().copied() else {
            self.programs[who].step = Step::Gone;
            return;
        };
        let step = self.programs[who].step;
        let next = match (step, does) {
            (Step::Gone, _) => unreachable!("it has gone"),
            (Step::Shows(at, word, said), _) => {
                let face = &mut self.faces[at];
                let silent = shape == Shape::ASendTellsNobody && said == Said::Went
                    || shape == Shape::AnErrorWakesNobody && said == Said::NobodyIsThere;
                if (word.change > face.change || shape == Shape::AFaceTakesAnOldWord) && !silent {
                    *face = word
                }
                let Said::Got(message) = said else {
                    return self.says(who, said);
                };
                Step::Copies(message)
            }
            (Step::Copies(message), _) => return self.says(who, Said::Got(message)),
            (_, Send(from, port)) => return self.sends(who, (from, port), shape),
            (Step::Begins | Step::InLine | Step::Sleeps(_), Receive(at)) => {
                if !self.lines[at].contains(&who) {
                    self.lines[at].push(who)
                }
                if self.lines[at].first() != Some(&who) {
                    Step::InLine
                } else if step == Step::InLine && shape == Shape::TheNextOneDoesntLook {
                    Step::Sleeps(self.faces[at].change)
                } else {
                    let seen = self.inboxes[at].change;
                    self.takes(who, at, shape).unwrap_or(Step::Sleeps(seen))
                }
            }
            (_, Peek(at)) => match self.inboxes[at].messages.first().copied() {
                Some(message) => {
                    self.programs[who].has = Some(message);
                    if shape == Shape::APeekLetsGoOfTheShare {
                        self.counted = self.counted.wrapping_sub(1)
                    }
                    Step::Copies(message)
                }
                None => return self.says(who, Said::Nothing),
            },
            (_, Watch(at)) => {
                let Word { there, change } = self.faces[at];
                if there.something() {
                    return self.says(who, Said::Sees(there));
                }
                Step::Sleeps(change)
            }
            (_, Bind(socket, at, lets)) => {
                let it = (socket, port_of(socket));
                let said = match self.table.binds(it, at, lets) {
                    true => Said::Done,
                    false => Said::Refused,
                };
                return self.says(who, said);
            }
            (step, Connect(socket, to)) => {
                let table_first = shape != Shape::AConnectTellsTheInboxFirst;
                match step {
                    Step::TakesItsPlace => {
                        self.table.places.extend(self.table.place_of(socket, to));
                        Step::SecondHalf
                    }
                    Step::Begins if table_first => {
                        self.table.leaves(socket);
                        let new = self.table.place_of(socket, to);
                        if shape == Shape::AConnectLetsGoOfItsClaim {
                            self.table.claims.retain(|it| it.who != socket)
                        }
                        if shape == Shape::AConnectIsTwoHolds {
                            Step::TakesItsPlace
                        } else {
                            self.table.places.extend(new);
                            Step::SecondHalf
                        }
                    }
                    Step::SecondHalf if !table_first => {
                        self.table.leaves(socket);
                        self.table.places.extend(self.table.place_of(socket, to));
                        return self.says(who, Said::Done);
                    }
                    Step::Begins | Step::SecondHalf => {
                        self.inboxes[socket].only = to;
                        if table_first {
                            return self.says(who, Said::Done);
                        }
                        Step::SecondHalf
                    }
                    Step::Looks(_)
                    | Step::Enters(..)
                    | Step::TellsItself
                    | Step::Shows(..)
                    | Step::Copies(_)
                    | Step::InLine
                    | Step::Sleeps(_)
                    | Step::Gone => unreachable!("a connect is never at {step:?}"),
                }
            }
            (step, Close(socket)) => {
                let table_first = shape != Shape::ACloseLeavesTheTableLast;
                if (step == Step::Begins) == table_first {
                    self.table.leaves(socket);
                    self.table.claims.retain(|it| it.who != socket)
                } else {
                    let inbox = &mut self.inboxes[socket];
                    inbox.is_over = true;
                    self.counted -= std::mem::take(&mut inbox.messages)
                        .iter()
                        .filter(|it| !self.is_somewhere(**it))
                        .count()
                }
                if step == Step::SecondHalf {
                    return self.says(who, Said::Done);
                }
                Step::SecondHalf
            }
            (step, Receive(_)) => unreachable!("a receive is never at {step:?}"),
        };
        self.programs[who].step = next
    }
    fn sends(&mut self, who: usize, (from, port): (Socket, Port), shape: Shape) {
        let next = match self.programs[who].step {
            Step::Looks(nth) => match self.table.finds(port, from, shape) {
                Some(to) => Step::Enters(nth, to),
                None => Step::TellsItself,
            },
            Step::Enters(nth, to) => {
                let message = self.programs[who].has.expect("it has one");
                let inbox = &mut self.inboxes[to];
                let over = inbox.is_over && shape != Shape::AClosedInboxTakesOneMore;
                let strange = inbox.only.is_some_and(|only| only != from);
                let is_full = inbox.messages.len() >= MOST;
                if over || strange && shape != Shape::AStrangerGetsIn {
                    match nth {
                        _ if shape == Shape::OneLookIsEnough => Step::TellsItself,
                        1 => Step::Looks(2),
                        _ if shape == Shape::TheSecondLookSaysNobody => Step::TellsItself,
                        _ => return self.says(who, Said::Lost),
                    }
                } else if is_full && shape != Shape::AFullInboxTakesOneMore {
                    return self.says(who, Said::Lost);
                } else {
                    inbox.messages.push(message);
                    let word = inbox.says();
                    self.lets_go(who);
                    Step::Shows(to, word, Said::Went)
                }
            }
            // Socket 2 wants to hear of it, as one that is connected does on Linux.
            Step::TellsItself if from == 2 => {
                self.lets_go(who);
                let own = &mut self.inboxes[from];
                own.error = true;
                Step::Shows(from, own.says(), Said::NobodyIsThere)
            }
            Step::TellsItself => return self.says(who, Said::NobodyIsThere),
            Step::Begins => {
                if self.inboxes[from].error {
                    let own = &mut self.inboxes[from];
                    own.error = shape == Shape::AnErrorIsToldTwice && own.change < 6;
                    Step::Shows(from, own.says(), Said::AnError)
                } else {
                    self.programs[who].has = Some((from, self.sent[from]));
                    self.sent[from] += 1;
                    self.counted = self.counted.wrapping_add(1);
                    Step::Looks(1)
                }
            }
            step @ (Step::Shows(..)
            | Step::Copies(_)
            | Step::InLine
            | Step::Sleeps(_)
            | Step::SecondHalf
            | Step::TakesItsPlace
            | Step::Gone) => unreachable!("a send is never at {step:?}"),
        };
        self.programs[who].step = next
    }
    fn nexts(&self, shape: Shape) -> Vec<Net> {
        let all = 0..self.programs.len();
        let inside = all.clone().find(|who| self.is_inside(*who));
        let alone = inside.filter(|_| shape == Shape::Whole);
        let mut nexts = vec![];
        for who in all.filter(|who| alone.is_none_or(|alone| alone == *who)) {
            if !self.can_go(who) {
                continue;
            }
            let mut next = self.clone();
            next.goes(who, shape);
            nexts.push(next);
            // With two changes beside it, a send may miss twice. This is a bit too kind: it may also say so if both changes come after the send has
            // gone in. `a_connect_hides_no_socket` checks the case with one change, and there nothing may be lost.
            if shape == Shape::Whole
                && self.changes > 1
                && matches!(self.programs[who].step, Step::Enters(..))
            {
                let mut lost = self.clone();
                lost.says(who, Said::Lost);
                nexts.push(lost)
            }
        }
        nexts
    }
    /// What is wrong at any moment.
    fn is_wrong_now(&self) -> Option<&'static str> {
        let in_hands = self.programs.iter().filter_map(|it| it.has);
        let in_inboxes = self.inboxes.iter().flat_map(|it| it.messages.iter());
        let all: HashSet<Message> = in_hands.chain(in_inboxes.copied()).collect();
        (all.len() != self.counted)
            .then_some("somebody has a message that doesn't count, or the other way round")
    }
    /// What is wrong once nobody goes on.
    fn is_wrong(&self) -> Option<&'static str> {
        for program in &self.programs {
            let at = match (program.step, program.todo.first()) {
                (Step::Gone, _) => continue,
                (Step::Sleeps(_) | Step::InLine, Some(Receive(at) | Watch(at))) => *at,
                _ => return Some("it stands still in a call that mustn't wait"),
            };
            if self.inboxes[at].now().there.something() {
                return Some("it sleeps, and there is something for it");
            }
        }
        let differs =
            |(inbox, face): (&Inbox, &Word)| !inbox.is_over && inbox.now().there != face.there;
        if self.inboxes.iter().zip(&self.faces).any(differs) {
            return Some("a face says something else than its inbox");
        }
        let late = |it: &Inbox| it.is_over && !it.messages.is_empty();
        self.inboxes
            .iter()
            .any(late)
            .then_some("a message lies in an inbox that is over")
    }
    fn end(&self) -> End {
        let programs = self.programs.iter();
        let programs = programs.map(|it| (it.said.clone(), it.step != Step::Gone));
        let inboxes = self.inboxes.iter();
        let inboxes = inboxes.map(|it| (it.messages.clone(), it.error));
        (programs.collect(), inboxes.collect())
    }
}

/// Every end that programs can come to, and what is wrong with the first bad one.
fn ends(start: &Net, shape: Shape) -> (HashSet<End>, Option<String>) {
    let (mut seen, mut todo) = (HashSet::from([start.clone()]), vec![start.clone()]);
    let (mut ends, mut bad) = (HashSet::new(), None);
    while let Some(net) = todo.pop() {
        let nexts = net.nexts(shape);
        let is_over = nexts.is_empty();
        let why = net
            .is_wrong_now()
            .or_else(|| is_over.then(|| net.is_wrong()).flatten());
        if let (Some(why), None) = (why, &bad) {
            bad = Some(format!("{why}: {net:#?}"))
        }
        if is_over {
            ends.insert(net.end());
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
fn wrong(start: &Net, shape: Shape) -> Option<String> {
    let (whole, bad) = ends(start, Shape::Whole);
    assert_eq!(bad, None, "the yardstick itself is wrong");
    let (ours, bad) = ends(start, shape);
    let other = ours.difference(&whole).next();
    bad.or_else(|| other.map(|end| format!("nobody can count on this: {end:?}")))
}

/// What one program does. Sockets 0 and 4 are for one address, 1 is for all of them, and 2 and 3 send.
fn calls() -> Vec<Vec<Does>> {
    vec![
        vec![Send(2, 0)],
        vec![Send(2, 0), Send(2, 0)],
        vec![Send(3, 0)],
        vec![Send(3, 0), Send(3, 2)],
        vec![Receive(0)],
        vec![Receive(0), Peek(0)],
        vec![Receive(1)],
        vec![Receive(2)],
        vec![Peek(0)],
        vec![Watch(0)],
        vec![Watch(2)],
        vec![Connect(0, Some(2))],
        // Once it has connected and found nothing, no stranger's message comes any more.
        vec![Connect(0, Some(2)), Peek(0)],
        vec![Connect(0, Some(2)), Connect(0, None)],
        vec![Connect(4, Some(2)), Connect(4, None)],
        vec![Bind(4, At::One, false)],
        vec![Close(0)],
        vec![Close(4)],
    ]
}
/// Which socket a call keeps open, and whether that is its end.
fn socket_of(does: Does) -> (Socket, bool) {
    match does {
        Send(it, _) | Receive(it) | Peek(it) | Watch(it) | Connect(it, _) | Bind(it, ..) => {
            (it, false)
        }
        Close(it) => (it, true),
    }
}
/// A close means that nobody else has the socket, and one connect or bind of a socket goes on at a time. Both have rules of their own, and here they are just so.
///
/// Only one of them sends twice. Others that do so as well take three quarters of the time, and meet nobody in a new way.
fn can_be(programs: &[&[Does]], bound: &[(Socket, At, bool)]) -> bool {
    let twice = |todo: &&&[Does]| matches!(todo[..], [Send(..), Send(..)]);
    if programs.iter().filter(twice).count() > 1 {
        return false;
    }
    let is_bound = |it: Socket| it == 2 || it == 3 || bound.iter().any(|(who, ..)| *who == it);
    programs.iter().enumerate().all(|(nth, todo)| {
        todo.iter().all(|does| {
            let (socket, closes) = socket_of(*does);
            let binds = matches!(does, Bind(..));
            let becomes = binds || matches!(does, Connect(..));
            let others = programs
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != nth);
            let mut others = others.flat_map(|(_, todo)| todo.iter());
            let in_the_way = others.any(|other| {
                let (its, _) = socket_of(*other);
                let too = matches!(other, Bind(..) | Connect(..));
                its == socket && (closes || becomes && too)
            });
            is_bound(socket) != binds && !in_the_way
        })
    })
}
/// Who is bound before, the oldest first.
type Bound = &'static [(Socket, At, bool)];
const STARTS: [Bound; 5] = [
    &[],
    &[(0, At::One, false)],
    &[(1, At::All, true), (0, At::One, true)],
    &[(0, At::One, true), (4, At::One, true)],
    &[(1, At::All, true), (0, At::One, true), (4, At::One, true)],
];
/// All starts with two or three programs.
fn starts() -> Vec<(String, Net)> {
    let (all, mut starts) = (calls(), vec![]);
    for bound in STARTS {
        for (n, one) in all.iter().enumerate() {
            for (m, other) in all.iter().enumerate().skip(n) {
                let two: [&[Does]; 2] = [one, other];
                if can_be(&two, bound) {
                    let name = format!("{bound:?}: {one:?} | {other:?}");
                    starts.push((name, Net::new(bound, &two)))
                }
                for third in &all[m..] {
                    let three: [&[Does]; 3] = [one, other, third];
                    if can_be(&three, bound) {
                        let name = format!("{bound:?}: {one:?} | {other:?} | {third:?}");
                        starts.push((name, Net::new(bound, &three)))
                    }
                }
            }
        }
    }
    starts
}

/// No mistake: it tries the sketch in this file, which has none planted. The last test here has the wrong shapes.
#[test]
fn every_end_is_one_that_programs_can_count_on() {
    let all = starts();
    println!("{} starts", all.len());
    for (name, start) in &all {
        assert_eq!(wrong(start, Shape::Ours), None, "{name}")
    }
    assert!(all.len() > 1_000, "only {} starts", all.len())
}
/// What the programs can hear, and nothing else.
fn hears(bound: &[(Socket, At, bool)], programs: &[&[Does]], who: usize) -> HashSet<Vec<Said>> {
    let start = Net::new(bound, programs);
    assert_eq!(wrong(&start, Shape::Ours), None);
    let (ends, _) = ends(&start, Shape::Ours);
    ends.into_iter()
        .map(|(programs, _)| programs[who].0.clone())
        .collect()
}
/// No mistake: the last test here has the shapes in which one of the two hears something else.
#[test]
fn a_connect_hides_no_socket() {
    // Somebody else's message goes to the socket for all addresses by then, or to this one if it came before.
    let bound = [(1, At::All, true), (0, At::One, true)];
    let connects = [Connect(0, Some(2))];
    let said = hears(&bound, &[&connects, &[Send(3, 0)]], 1);
    assert_eq!(said, HashSet::from([vec![Said::Went]]));
    // The one whom it connects to finds it at each moment.
    let bound = [(0, At::One, false)];
    let said = hears(&bound, &[&connects, &[Send(2, 0)]], 1);
    assert_eq!(said, HashSet::from([vec![Said::Went]]));
    // And nobody gets in beside it.
    let binds = [Bind(4, At::One, false)];
    let said = hears(&bound, &[&connects, &binds], 1);
    assert_eq!(said, HashSet::from([vec![Said::Refused]]))
}
/// No mistake: each of the wrong shapes is one, and this test fails if the sketch takes any of them for a good one.
#[test]
fn the_sketch_finds_each_wrong_shape() {
    const ONE: Bound = &[(0, At::One, false)];
    const ALL_BEHIND: Bound = &[(1, At::All, true), (0, At::One, true)];
    const TWO: Bound = &[(0, At::One, true), (4, At::One, true)];
    const CONNECTS: Does = Connect(0, Some(2));
    const AGAIN: Does = Connect(0, None);
    const SENDS: Does = Send(2, 0);
    const A_STRANGER: Does = Send(3, 0);
    let all: [(Shape, Bound, &[&[Does]]); 19] = [
        (Shape::AConnectIsTwoHolds, ONE, &[&[SENDS], &[CONNECTS]]),
        (
            Shape::AConnectLetsGoOfItsClaim,
            ONE,
            &[&[Bind(4, At::One, false)], &[CONNECTS]],
        ),
        (
            Shape::AConnectTellsTheInboxFirst,
            ALL_BEHIND,
            &[&[A_STRANGER], &[CONNECTS]],
        ),
        (
            Shape::AStrangerGetsIn,
            ONE,
            &[&[A_STRANGER], &[CONNECTS, Peek(0)]],
        ),
        (Shape::OneLookIsEnough, ALL_BEHIND, &[&[SENDS], &[Close(0)]]),
        (
            Shape::TheSecondLookSaysNobody,
            ALL_BEHIND,
            &[&[A_STRANGER], &[CONNECTS, AGAIN]],
        ),
        (
            Shape::ACloseLeavesTheTableLast,
            ONE,
            &[&[SENDS], &[Close(0)]],
        ),
        (
            Shape::AClosedInboxTakesOneMore,
            ONE,
            &[&[SENDS], &[Close(0)]],
        ),
        (Shape::TheOldestGetsIt, TWO, &[&[SENDS]]),
        (Shape::AllAddressesComeFirst, ALL_BEHIND, &[&[SENDS]]),
        (
            Shape::AFullInboxTakesOneMore,
            ONE,
            &[&[SENDS, SENDS, SENDS]],
        ),
        (
            Shape::AFaceTakesAnOldWord,
            ONE,
            &[&[SENDS], &[Receive(0)], &[Watch(0)]],
        ),
        (Shape::ASendTellsNobody, ONE, &[&[SENDS], &[Receive(0)]]),
        (Shape::AnErrorWakesNobody, &[], &[&[SENDS], &[Receive(2)]]),
        (
            Shape::TheNextOneDoesntLook,
            ONE,
            &[&[SENDS, SENDS], &[Receive(0)], &[Receive(0)]],
        ),
        (Shape::AnErrorIsToldTwice, &[], &[&[SENDS, SENDS, SENDS]]),
        (
            Shape::AnErrorTakesAMessage,
            &[],
            &[&[SENDS], &[Send(3, 2)], &[Receive(2)]],
        ),
        (
            Shape::ATakenOneCountsNoMore,
            ONE,
            &[&[SENDS], &[Receive(0)], &[Peek(0)]],
        ),
        (Shape::APeekLetsGoOfTheShare, ONE, &[&[SENDS], &[Peek(0)]]),
    ];
    for (shape, bound, programs) in all {
        let start = Net::new(bound, programs);
        assert_eq!(wrong(&start, Shape::Ours), None, "the start for {shape:?}");
        let why = wrong(&start, shape);
        let why = why.unwrap_or_else(|| panic!("the sketch doesn't notice {shape:?}"));
        println!("{shape:?}: {}", why.lines().next().unwrap_or_default())
    }
}

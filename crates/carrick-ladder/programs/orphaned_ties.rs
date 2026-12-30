#![no_std]
#![no_main]

//! What ties a group to its session: setpgid(2), signal(7). A member does whose parent is in the same session and in another group. Without any
//! the group is orphaned, and nobody there stops for a terminal's signals. The pages leave open:
//!
//! - whether a member that has ended still counts, as long as nobody has waited for it
//! - whether a new parent counts, if the old one has just ended
//! - what a group hears if somebody only moves its last tie to another group
//! - whether a member that is killed while it stands is one that stands
//!
//! This process is in another session than all others here. It gets the children that they leave behind, so it can wait for them.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SETSID: u64 = number(112, 157);
const SIGHUP: u64 = 1;
const SIGTSTP: u64 = 20;
const SIGTTIN: u64 = 21;
const SIGTTOU: u64 = 22;
const PR_SET_CHILD_SUBREAPER: u64 = 36;
const WUNTRACED: u64 = 2;

/// What the member is told to do, unless it's told a signal's number, which it sends itself.
const END: i64 = 0;
const CATCH: i64 = -1;

/// What the member, this process and the leader need to talk to each other.
struct Ends {
    /// Who the member is.
    hears: Reader,
    tells: Writer,
    /// What it has to do.
    told: Reader,
    tell: Writer,
    /// So many of these things it has done, and one more once it's there.
    done: Together,
}
impl Ends {
    fn new() -> Ends {
        let (hears, tells) = Pipe::ends();
        let (told, tell) = Pipe::ends();
        Ends {
            hears,
            tells,
            told,
            tell,
            done: Together::new(),
        }
    }
}
/// Stops this program if one of its children has ended and nobody knows of that. It would wait in vain for that one.
#[track_caller]
fn nobody_has_gone() {
    const P_ALL: u64 = 0;
    const WEXITED: u64 = 4;
    const WNOWAIT: u64 = 1 << 24;
    let mut info = Info::EMPTY;
    let options = WEXITED | WNOHANG | WNOWAIT;
    must(call(WAITID, [P_ALL, 0, &raw mut info as u64, options]));
    if info.pid != 0 {
        stop(b"  somebody has gone ", 0)
    }
}
#[track_caller]
fn until_all_do(is_so: impl Fn() -> bool) {
    until(|| {
        let is_so = is_so();
        if !is_so {
            nobody_has_gone()
        }
        is_so
    })
}

/// Whoever is asked. It does what it's told, and says when it has done it.
struct Member {
    id: u64,
    told: Writer,
    done: Together,
    did: usize,
}
impl Member {
    /// What it does all the time.
    fn does(ends: &Ends) -> ! {
        // So it hears if nobody is there any more who could tell it something, and so does whoever listens to it.
        must(call(CLOSE, [ends.tell.0]));
        must(call(CLOSE, [ends.tells.0]));
        let (told, done) = (&ends.told, ends.done);
        block_only(only(SIGHUP) | only(SIGCONT));
        loop {
            done.add();
            match told.take() {
                END => {
                    say_set(b"    these wait for the member ", waiting());
                    exit(3)
                }
                CATCH => Action::heard(0).set(SIGTSTP),
                signal => {
                    send(signal as u64);
                    if how_many() > 0 {
                        say_heard(b"    its handler hears ")
                    }
                }
            }
        }
    }
    /// The leader has made it.
    fn is_ready(ends: Ends) -> Member {
        ends.tells.close();
        let id = ends.hears.take() as u64;
        let (told, done) = (ends.tell, ends.done);
        until_all_do(|| done.get() == 1);
        Member {
            id,
            told,
            done,
            did: 1,
        }
    }
    fn goes_on(&mut self) {
        self.did += 1;
        until_all_do(|| self.done.get() == self.did)
    }
    /// Whether the signal stops it. Then it goes on after that.
    fn sends_itself(&mut self, words: &[u8], signal: u64) {
        self.told.give(signal as i64);
        let stops = until_some(|| {
            let mut status = 0;
            let args = [self.id, &raw mut status as u64, WNOHANG | WUNTRACED];
            if must(call(WAIT4, args)) == self.id {
                return Some(true);
            }
            nobody_has_gone();
            (self.done.get() > self.did).then_some(false)
        });
        say(words, stops.into());
        if stops {
            must(call(KILL, [self.id, SIGCONT]));
        }
        self.goes_on()
    }
    /// It has to stand until somebody lets it go on.
    fn stands(&self) {
        must(call(KILL, [self.id, SIGSTOP]));
        let mut status = 0u32;
        must(call(WAIT4, [self.id, &raw mut status as u64, WUNTRACED]));
    }
    /// It goes on, if it hasn't yet, and says what it has got before that. If it's another one's child, that one waits for it.
    fn ends(self) {
        must(call(KILL, [self.id, SIGCONT]));
        self.told.give(END);
        self.told.close()
    }
}
const WNOHANG: u64 = 1;

/// Somebody who leads a session and does what this process tells it, one thing after the other.
struct Leader {
    id: u64,
    steps: Writer,
    done: Together,
    did: usize,
}
impl Leader {
    fn new(does: impl FnOnce(&dyn Fn())) -> Leader {
        let steps = Pipe::new();
        let done = Together::new();
        let id = fork();
        if id == 0 {
            must(call(SETSID, []));
            let reader = steps.reader();
            does(&|| {
                done.add();
                reader.wait()
            });
            exit(0)
        }
        Leader {
            id,
            steps: steps.writer(),
            done,
            did: 0,
        }
    }
    /// It has done what comes before its next step.
    fn is_there(&mut self) {
        self.did += 1;
        until_all_do(|| self.done.get() == self.did)
    }
    /// It takes that step now.
    fn goes_on(&mut self, words: &[u8]) {
        title(words);
        self.steps.give(1);
        self.is_there()
    }
    fn ends(self) {
        self.steps.give(1);
        ended(self.id, 0)
    }
}

/// A child of the leader's that does nothing until it's told to end.
struct Tie {
    id: u64,
    ends: Pipe,
}
impl Tie {
    /// It begins a group of its own, or joins this one.
    fn new(group: Option<u64>) -> Tie {
        let ends = Pipe::new();
        let id = fork();
        if id == 0 {
            ends.reader().wait();
            exit(0)
        }
        must(call(SETPGID, [id, group.unwrap_or(id)]));
        Tie { id, ends }
    }
    /// It ends, and nobody waits for it yet.
    fn ends(&self) {
        self.ends.writer().give(1);
        has_ended(self.id)
    }
}
/// How the member's own parent ends.
#[derive(Clone, Copy, PartialEq)]
enum Parent {
    /// It's in the member's group.
    IsInTheGroup,
    /// It's in the leader's group, and the member in one of its own. It has seen the member stop before it ends.
    IsATie,
}
/// Somebody whose parent has ended by the time that this returns. That one has told who it is. The two were in `group`, or in a new one if it's 0.
/// Or the member had one for itself.
fn a_member(group: u64, parent: Parent, ends: &Ends) {
    let done = ends.done;
    let one = fork();
    if one == 0 {
        if parent == Parent::IsInTheGroup {
            must(call(SETPGID, [0, group]));
        }
        let member = fork();
        if member == 0 {
            Member::does(ends)
        }
        ends.tells.give(member as i64);
        if parent == Parent::IsATie {
            must(call(SETPGID, [member, member]));
            until_all_do(|| done.get() == 1);
            must(call(KILL, [member, SIGSTOP]));
            let mut status = 0u32;
            must(call(WAIT4, [member, &raw mut status as u64, WUNTRACED]));
        }
        exit(0)
    }
    ended(one, 0)
}

fn no_parent_counts() {
    title(b"a group whose only parent is in it");
    let ends = Ends::new();
    let mut leader = Leader::new(|next| {
        a_member(0, Parent::IsInTheGroup, &ends);
        next()
    });
    leader.is_there();
    let mut member = Member::is_ready(ends);
    member.sends_itself(b"  SIGTSTP stops it ", SIGTSTP);
    member.sends_itself(b"  SIGTTIN stops it ", SIGTTIN);
    member.sends_itself(b"  SIGTTOU stops it ", SIGTTOU);
    member.sends_itself(b"  SIGSTOP stops it ", SIGSTOP);
    member.told.give(CATCH);
    member.goes_on();
    member.sends_itself(b"  SIGTSTP with a handler stops it ", SIGTSTP);
    let id = member.id;
    member.ends();
    ended(id, 3);
    leader.ends()
}

fn whoever_has_ended() {
    title(b"a group with one tie");
    let ends = Ends::new();
    let mut leader = Leader::new(|next| {
        let tie = Tie::new(None);
        a_member(tie.id, Parent::IsInTheGroup, &ends);
        next();
        tie.ends();
        next();
        ended(tie.id, 0);
        next()
    });
    leader.is_there();
    let mut member = Member::is_ready(ends);
    member.sends_itself(b"    SIGTSTP stops the member ", SIGTSTP);
    leader.goes_on(b"  the tie ends, and nobody has waited for it yet");
    member.sends_itself(b"    SIGTSTP stops the member ", SIGTSTP);
    leader.goes_on(b"  somebody has waited for it");
    member.sends_itself(b"    SIGTSTP stops the member ", SIGTSTP);
    let id = member.id;
    member.ends();
    ended(id, 3);
    leader.ends()
}

fn one_after_the_other() {
    title(b"a group with two ties, and a member stands");
    let ends = Ends::new();
    let mut leader = Leader::new(|next| {
        let tie = Tie::new(None);
        let other = Tie::new(Some(tie.id));
        a_member(tie.id, Parent::IsInTheGroup, &ends);
        next();
        tie.ends();
        other.ends();
        next();
        ended(tie.id, 0);
        ended(other.id, 0);
        next()
    });
    leader.is_there();
    let member = Member::is_ready(ends);
    member.stands();
    leader.goes_on(b"  both end, and nobody has waited for the first one yet");
    let id = member.id;
    member.ends();
    ended(id, 3);
    leader.goes_on(b"  somebody has waited for both");
    leader.ends()
}

fn moved_away() {
    title(b"a group with one tie, and a member stands");
    let ends = Ends::new();
    let mut leader = Leader::new(|next| {
        let tie = Tie::new(None);
        a_member(tie.id, Parent::IsInTheGroup, &ends);
        next();
        must(call(SETPGID, [tie.id, must(call(GETPID, []))]));
        next();
        tie.ends();
        ended(tie.id, 0);
        next()
    });
    leader.is_there();
    let member = Member::is_ready(ends);
    member.stands();
    leader.goes_on(b"  the tie is moved to another group");
    leader.goes_on(b"  and then it ends");
    let id = member.id;
    member.ends();
    ended(id, 3);
    leader.ends()
}

/// Nobody else in the group stands. So does anybody there hear of its end?
fn killed_while_it_stands() {
    title(b"a group with one tie. That one stands, and the member doesn't");
    let ends = Ends::new();
    let mut leader = Leader::new(|next| {
        let tie = Tie::new(None);
        a_member(tie.id, Parent::IsInTheGroup, &ends);
        let mut status = 0u32;
        must(call(KILL, [tie.id, SIGSTOP]));
        must(call(WAIT4, [tie.id, &raw mut status as u64, WUNTRACED]));
        next();
        must(call(KILL, [tie.id, SIGKILL]));
        must(call(WAIT4, [tie.id, &raw mut status as u64, 0]));
        next()
    });
    leader.is_there();
    let member = Member::is_ready(ends);
    leader.goes_on(b"  the tie is killed");
    let id = member.id;
    member.ends();
    ended(id, 3);
    leader.ends()
}

/// The member's own parent is a tie, and the group has no other one. `reaps` says who gets the member: somebody who is a tie again,
/// because it's the leader, or this process.
fn a_new_parent(words: &[u8], reaps: bool) {
    title(words);
    let ends = Ends::new();
    let mut leader = Leader::new(|next| {
        if reaps {
            must(call(PRCTL, [PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0]));
        }
        a_member(0, Parent::IsATie, &ends);
        next();
        if reaps {
            let mut status = 0u32;
            must(call(WAIT4, [u64::MAX, &raw mut status as u64, 0]));
        }
        next()
    });
    leader.is_there();
    let member = Member::is_ready(ends);
    let id = member.id;
    member.ends();
    if !reaps {
        ended(id, 3)
    }
    leader.steps.give(1);
    leader.is_there();
    leader.ends()
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    must(call(PRCTL, [PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0]));
    no_parent_counts();
    whoever_has_ended();
    one_after_the_other();
    moved_away();
    killed_while_it_stands();
    a_new_parent(
        b"a member stands, and its parent ends, the only tie. The new parent is in another session",
        false,
    );
    a_new_parent(b"the same, and the new parent leads the session", true)
}

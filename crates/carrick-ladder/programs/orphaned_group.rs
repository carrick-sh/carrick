#![no_std]
#![no_main]

//! setpgid(2) on an orphaned process group. A group has a tie to its session as long as one of it has a parent who is in the same session
//! and in another group. If the last tie goes because a process ends, and one of the group is stopped, each of it gets SIGHUP and then
//! SIGCONT. So nobody stays stopped whom no shell can let go on any more.
//!
//! The page doesn't say who is named as the sender, or what a group hears that has lost its tie in another way before. Real Linux does.
//!
//! This has to be the first process of its container: it gets the children that others leave behind, and is in another session than they.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SETSID: u64 = number(112, 157);
const SIGHUP: u64 = 1;
const WNOHANG: u64 = 1;

/// The word that somebody waits for before it goes on.
struct Word {
    reader: Reader,
    writer: Writer,
}
impl Word {
    fn new() -> Word {
        let (reader, writer) = Pipe::ends();
        Word { reader, writer }
    }
}

/// What the first process tells somebody to do. Each of these may cost the group its last tie.
#[derive(Clone, Copy)]
enum Step {
    /// The parent of the two begins a session of its own, and lives.
    ParentLeaves,
    ParentEnds,
    /// So does the parent's parent, who leads the session.
    LeaderEnds,
}
use Step::*;
#[derive(Clone, Copy)]
struct Scene {
    /// What whoever leads the session does at first. The group has it from there, so no signal comes before it.
    prepares: fn(),
    /// The first one stops then.
    stops: bool,
    /// Their parent is in their group too, and leads it. Otherwise it's in the group of whoever leads the session.
    parent_is_in: bool,
    /// So is a child of whoever leads the session.
    has_another_tie: bool,
    steps: &'static [Step],
}
/// All that the two signals do then is wait.
fn blocks_both() {
    block_only(only(SIGHUP) | only(SIGCONT))
}
const PLAIN: Scene = Scene {
    prepares: blocks_both,
    stops: true,
    parent_is_in: false,
    has_another_tie: false,
    steps: &[ParentEnds],
};

/// One of the group. Once it has the word, it says what waits for it, and ends with this code.
fn member(scene: Scene, stops: bool, word: &Word, tells: &Writer, code: u64) -> u64 {
    let child = fork();
    if child == 0 {
        // So the first process hears it if somebody has gone who should tell it something.
        must(call(CLOSE, [tells.0]));
        if stops {
            send(SIGSTOP)
        }
        word.reader.wait();
        let come = waiting();
        say_set(b"    these wait ", come);
        for signal in [SIGHUP, SIGCONT] {
            if come & only(signal) != 0 {
                let (set, mut info) = (only(signal), Info::EMPTY);
                let [set, place] = [&raw const set as u64, &raw mut info as u64];
                must(call(RT_SIGTIMEDWAIT, [set, place, 0, SET_LEN]));
                say(b"    signal ", info.signal.into());
                say(b"      code ", info.code.into());
                say(b"      from the process ", info.pid.into());
            }
        }
        exit(code)
    }
    child
}
fn joins(child: u64, group: u64) {
    must(call(SETPGID, [child, group]));
}

fn scene(words: &[u8], scene: Scene) {
    title(words);
    let (hears, tells) = Pipe::ends();
    let [first, second, tie, parents, leaders] = [(); 5].map(|()| Word::new());
    let leader = fork();
    if leader == 0 {
        must(call(SETSID, []));
        (scene.prepares)();
        let mut group = 0;
        if scene.has_another_tie {
            group = member(scene, false, &tie, &tells, 5);
            joins(group, group)
        }
        tells.give(group as i64);
        let parent = fork();
        if parent == 0 {
            if scene.parent_is_in {
                group = must(call(GETPID, []));
                joins(group, group)
            }
            let one = member(scene, scene.stops, &first, &tells, 3);
            joins(one, group);
            if group == 0 {
                group = one
            }
            let other = member(scene, false, &second, &tells, 4);
            joins(other, group);
            if scene.stops {
                is_stopped(one, 0);
            }
            tells.give(one as i64);
            tells.give(other as i64);
            for step in scene.steps {
                match step {
                    ParentLeaves => {
                        parents.reader.take();
                        must(call(SETSID, []));
                        tells.give(0)
                    }
                    ParentEnds => {
                        parents.reader.take();
                        exit(0)
                    }
                    LeaderEnds => (),
                }
            }
            exit(1)
        }
        ended(parent, 0);
        tells.give(0);
        leaders.reader.take();
        exit(0)
    }
    tells.close();
    let [tied, one, other] = [(); 3].map(|()| hears.take() as u64);
    let mut leader_lives = true;
    let mut stopped = false;
    for step in scene.steps {
        match step {
            ParentLeaves => {
                title(b"  their parent begins a session of its own");
                parents.writer.give(0);
                hears.take();
                // The child isn't this one's yet.
                continue;
            }
            ParentEnds => {
                title(b"  their parent ends");
                parents.writer.give(0);
                hears.take();
            }
            LeaderEnds => {
                title(b"  whoever leads the session ends");
                leaders.writer.give(0);
                ended(leader, 0);
                leader_lives = false
            }
        }
        stopped = is_stopped(one, WNOHANG);
        say(b"    the first one is stopped ", stopped.into())
    }
    if stopped {
        title(b"  nobody has let it go on, so SIGCONT comes from here");
        must(call(KILL, [one, SIGCONT]));
    }
    let members: [(&[u8], &Word, u64); 3] = [
        (b"  the first one", &first, one),
        (b"  the other one", &second, other),
        (b"  their other tie", &tie, tied),
    ];
    for (words, word, number) in members {
        if number != 0 {
            title(words);
            word.writer.give(0);
            say(b"    it ends with ", end_of(number).into())
        }
    }
    if leader_lives {
        leaders.writer.give(0);
        ended(leader, 0)
    }
    for word in [first, second, tie, parents, leaders] {
        word.reader.close();
        word.writer.close()
    }
    hears.close()
}

fn main(start: Start) {
    if must(call(GETPID, [])) != 1 {
        title(b"this has to be process 1");
        exit(2)
    }
    if !start.part.is_empty() {
        no_such_part()
    }
    scene(b"one of two is stopped, and both block the signals", PLAIN);
    let prepares = || block_only(NONE_AT_ALL);
    scene(
        b"the same, and nobody blocks or handles anything",
        Scene { prepares, ..PLAIN },
    );
    let prepares = || {
        block_only(NONE_AT_ALL);
        Action::plain(IGNORE).set(SIGHUP)
    };
    scene(
        b"the same, and both ignore SIGHUP",
        Scene { prepares, ..PLAIN },
    );
    scene(
        b"nobody is stopped",
        Scene {
            stops: false,
            ..PLAIN
        },
    );
    scene(
        b"their parent leads their group",
        Scene {
            parent_is_in: true,
            ..PLAIN
        },
    );
    let steps = &[ParentEnds, LeaderEnds];
    scene(
        b"there is another tie",
        Scene {
            has_another_tie: true,
            steps,
            ..PLAIN
        },
    );
    let steps = &[ParentLeaves, ParentEnds];
    scene(b"the tie goes before its end", Scene { steps, ..PLAIN });
}
/// Whether a child is stopped. It waits until it is or ends, unless there is something else among the options. It can be told again then:
/// waitid(2).
fn is_stopped(child: u64, options: u64) -> bool {
    const P_PID: u64 = 1;
    const WSTOPPED: u64 = 2;
    const WEXITED: u64 = 4;
    const WNOWAIT: u64 = 1 << 24;
    const CLD_STOPPED: i32 = 5;
    let mut info = Info::EMPTY;
    let options = options | WSTOPPED | WEXITED | WNOWAIT;
    must(call(WAITID, [P_PID, child, &raw mut info as u64, options]));
    info.code == CLD_STOPPED
}

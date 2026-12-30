//! The end of a machine in every order of its threads: a stop and a kill that come back within a time that their caller knows (#5573).
//!
//! [`Board`] is a model of the one in `jobs.rs`, with what `api.rs` does with it: one lock, one condition, and the kernel's question. **It
//! doesn't run the library's own code,** because that one's lock also covers programs, streams and threads that loom can't have. What holds the
//! two together is that mistakes have the same names here and there: most of them are planted in both, and tests on either side notice them.
//! They are in `src/mistakes.rs`. The host makes no changes for anybody yet, so [`Change`] is only here: it's how that has to be when shared
//! folders come.
//!
//! What must hold:
//! - Whoever stops the machine comes back, also if the kernel never says anything, and if a CPU never comes out of the host.
//! - Everybody hears the same end, and it never changes.
//! - A kill that takes too long ends nothing else. It stays asked, and whoever reads the program's pipe is let go once it is done.
//! - No time that is up answers a change that the host is making. Whoever stops the machine hears that it is still on its way.
//!
//! What it leaves out:
//! - How long anything takes. Loom has no clock, so a time is up whenever [`Clock`] says so: at any moment. A scenario without one has a
//!   kernel that answers. If a wake-up is lost there, no clock hides it.
//! - The time that programs may go on, and the time for what they wrote to something that we were lent. Both have an end already.
//! - More than one CPU, but for `a_cpu_that_the_host_keeps`. Loom has five threads at most.
//! - The embedder's clock, whose thread may hang too. That is one more wait of the same kind, and `jobs.rs` has a test for it.
//! - The kick itself. `carrick-machine` and each backend have tests for that.
use carrick_wire::wrong;
use loom::{
    sync::{Arc, Condvar, Mutex, MutexGuard},
    thread::{JoinHandle, spawn},
};

mod holds {
    carrick_model::scenarios! {
        a_stop_that_is_answered = super::a_stop_that_is_answered, Some(3);
        a_kernel_that_never_asks = super::a_kernel_that_never_asks, Some(1);
        an_answer_as_the_time_is_up = super::an_answer_as_the_time_is_up, Some(3);
        a_cpu_that_the_host_keeps = super::a_cpu_that_the_host_keeps, Some(1);
        a_kill_that_takes_too_long = super::a_kill_that_takes_too_long, Some(3);
        a_kill_beside_a_stop = super::a_kill_beside_a_stop, Some(3);
        a_change_on_its_way = super::a_change_on_its_way, Some(1);
    }
}

/// One of the machine's two programs.
type Job = usize;
const JOBS: usize = 2;

/// Why there is no machine any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Over {
    /// The kernel has halted, as it was asked to.
    Stopped,
    /// It hasn't in time, and every CPU has left all the same.
    Late,
    /// It hasn't, and somebody's thread is still in the host.
    Stuck,
}
/// What the kernel hears.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    Kill(Job),
    Stop,
}
/// How a kill came back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Killed {
    Done,
    /// Not in time. The machine goes on, and so does the kill.
    NotYet,
    Over(Over),
}
/// A rename in a shared folder, which only the host can finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    None,
    OnItsWay,
    Done,
    /// The program has heard an error, and nobody knows whether it happened. Only an embedder may choose that.
    GivenUp,
}

#[derive(Default)]
struct Program {
    /// Somebody wants it killed, and the kernel hasn't heard that yet.
    wanted: bool,
    /// The kernel has ended it.
    killed: bool,
    /// Nobody waits any more for whoever reads its pipe.
    let_go: bool,
}
struct Now {
    /// The kernel's question lies here, and nobody has answered it.
    asking: bool,
    /// The answer to it.
    command: Option<Command>,
    /// The kernel has heard of this kill. It has done it once it asks again.
    told: Option<Job>,
    programs: [Program; JOBS],
    /// Somebody stops the machine, and nothing starts any more.
    stopping: bool,
    /// The kernel is to hear that, after all kills.
    stop_wanted: bool,
    /// Nobody waits for the kernel any more. Each CPU has been kicked.
    late: bool,
    /// How many CPUs' threads are still there.
    here: u32,
    over: Option<Over>,
    change: Change,
    /// What the [`Clock`] says.
    time_is_up: bool,
}
impl Now {
    /// The kernel is to kill this one, unless it has, or is about to.
    fn wants(&mut self, job: Job) {
        let is_told = self.told == Some(job);
        let program = &mut self.programs[job];
        program.wanted = !program.killed && !is_told;
    }
    /// Answers the kernel's question, if it has asked and there is something to say. Kills go first: after a `Stop` it asks no more, so
    /// nobody would hear that one is done.
    fn answers(&mut self) {
        if !self.asking {
            return;
        }
        let kill = self.programs.iter().position(|it| it.wanted);
        let kill = kill.filter(|_| !(self.stop_wanted && wrong!(AStopOvertakesTheKills)));
        self.command = if let Some(job) = kill {
            self.programs[job].wanted = false;
            self.told = Some(job);
            Some(Command::Kill(job))
        } else if self.stop_wanted {
            self.stop_wanted = false;
            Some(Command::Stop)
        } else {
            return;
        };
        self.asking = false;
    }
}
struct Board {
    now: Mutex<Now>,
    changed: Condvar,
}

/// The time that somebody gives the machine. It's up at any moment, or never. Whoever sleeps at the board looks at it under the board's
/// lock, so it lies there.
#[derive(Clone, Copy)]
struct Clock;
/// The clock runs on a thread of its own, and wakes whoever sleeps, as the end of a `wait_timeout` does.
fn runs(board: &Arc<Board>) -> JoinHandle<()> {
    beside(board, |board| {
        board.now().time_is_up = true;
        board.changed.notify_all()
    })
}

impl Board {
    fn new(cpus: u32) -> Arc<Board> {
        Arc::new(Board {
            now: Mutex::new(Now {
                asking: false,
                command: None,
                told: None,
                programs: Default::default(),
                stopping: false,
                stop_wanted: false,
                late: false,
                here: cpus,
                over: None,
                change: Change::None,
                time_is_up: false,
            }),
            changed: Condvar::new(),
        })
    }
    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap()
    }
    /// Until `ready` has an answer, or the time is up. `None` is no limit, as in a scenario whose kernel answers.
    fn wait<T>(
        &self,
        clock: Option<Clock>,
        mut ready: impl FnMut(&mut Now) -> Option<T>,
    ) -> (MutexGuard<'_, Now>, Option<T>) {
        let mut now = self.now();
        loop {
            let is_up = clock.is_some() && now.time_is_up;
            if is_up && wrong!(TheTimeCountsMoreThanTheAnswer) {
                return (now, None);
            }
            // First of all: whatever has come by then counts, also if the time is up.
            if let Some(answer) = ready(&mut now) {
                return (now, Some(answer));
            }
            if is_up {
                return (now, None);
            }
            now = self.changed.wait(now).unwrap();
        }
    }
}

/// The embedder's side.
impl Board {
    /// `kernel` is how long the kernel has to end its programs and halt, and `cpus` how long each CPU has to leave after that. Says how
    /// the machine ended, and whether the host still makes a change for it.
    fn stop(&self, kernel: Option<Clock>, cpus: Option<Clock>) -> (Over, bool) {
        {
            let mut now = self.now();
            assert!(!now.stopping, "only one stops it here");
            now.stopping = true;
            (0..JOBS).for_each(|job| now.wants(job));
            now.stop_wanted = true;
            now.answers();
            self.changed.notify_all();
        }
        let kernel = kernel.filter(|_| !wrong!(AStopWaitsForTheKernel));
        let (mut now, over) = self.wait(kernel, |now| now.over);
        if let Some(over) = over {
            return self.says(now, over);
        }
        now.late = true;
        if wrong!(TheTimeGivesUpAChange) && now.change == Change::OnItsWay {
            now.change = Change::GivenUp;
        }
        // The kick: it reaches a CPU wherever it is in the guest.
        self.changed.notify_all();
        drop(now);
        let cpus = cpus.filter(|_| !wrong!(AStopWaitsForEachCpu));
        let (mut now, over) = self.wait(cpus, |now| now.over);
        let over = over.unwrap_or_else(|| {
            now.over = Some(Over::Stuck);
            if !wrong!(OnlyWhoeverStopsItHears) {
                self.changed.notify_all();
            }
            Over::Stuck
        });
        self.says(now, over)
    }
    fn says(&self, now: MutexGuard<'_, Now>, over: Over) -> (Over, bool) {
        let on_its_way = now.change == Change::OnItsWay && !wrong!(NobodySaysWhatIsOnItsWay);
        (over, on_its_way)
    }
    /// The board remembers it, and not whoever calls. So it's done and its pipe is let go, also if nobody waits for that any more.
    fn kill(&self, job: Job, clock: Option<Clock>) -> Killed {
        {
            let mut now = self.now();
            if let Some(over) = now.over {
                return Killed::Over(over);
            }
            now.wants(job);
            now.answers();
            self.changed.notify_all();
        }
        let (mut now, done) = self.wait(clock, |now| {
            let done = now.programs[job].killed.then_some(Killed::Done);
            done.or(now.over.map(Killed::Over))
        });
        if done == Some(Killed::Done) && wrong!(OnlyWhoeverKillsLetsGo) {
            now.programs[job].let_go = true;
        }
        if done.is_none() && wrong!(AKillGivesUpTheMachine) {
            now.late = true;
            self.changed.notify_all();
        }
        done.unwrap_or(Killed::NotYet)
    }
    /// Whoever waits for something that never comes. The end of the machine is all that they hear.
    fn hears_the_end(&self) -> Over {
        self.wait(None, |now| now.over)
            .1
            .expect("there is no clock")
    }
}

/// What a CPU's thread does.
impl Board {
    /// The kernel asks for its next command. By then it has carried out the last one.
    fn asks(&self) {
        let mut now = self.now();
        // Whatever it still sends, nobody needs it.
        if now.late && !wrong!(ALateCpuIsHeard) {
            return;
        }
        assert!(now.over.is_none(), "a CPU is heard after the end");
        if let Some(job) = now.told.take() {
            now.programs[job].killed = true;
            now.programs[job].let_go = !wrong!(OnlyWhoeverKillsLetsGo);
        }
        now.asking = true;
        now.answers();
        self.changed.notify_all();
    }
    /// It sleeps in the guest until there is a command. `None`: it was kicked, and never goes back there.
    fn next(&self) -> Option<Command> {
        let next = |now: &mut Now| match now.late {
            true => Some(None),
            false => now.command.take().map(Some),
        };
        self.wait(None, next).1.expect("there is no clock")
    }
    /// It sleeps in the guest until it is kicked.
    fn sleeps(&self) {
        let _kicked = self.wait(None, |now| now.late.then_some(()));
    }
    fn leaves(&self) {
        let mut now = self.now();
        now.here -= 1;
        if now.here > 0 {
            return;
        }
        let over = match now.late {
            true => Over::Late,
            false => Over::Stopped,
        };
        if wrong!(TheLastCpuSaysItAgain) {
            now.over = Some(over);
        }
        now.over.get_or_insert(over);
        self.changed.notify_all();
    }
    /// A whole kernel that answers. Says what it has heard.
    fn kernel(&self) -> Vec<Command> {
        let mut heard = Vec::new();
        loop {
            self.asks();
            let Some(command) = self.next() else {
                break;
            };
            heard.push(command);
            if command == Command::Stop {
                break;
            }
        }
        self.leaves();
        heard
    }
}
fn beside<R: 'static>(board: &Arc<Board>, f: impl FnOnce(&Board) -> R + 'static) -> JoinHandle<R> {
    let board = board.clone();
    spawn(move || f(&board))
}

/// There is no clock, so whoever sleeps past an answer sleeps for ever.
fn a_stop_that_is_answered() {
    let board = Board::new(1);
    let kernel = beside(&board, Board::kernel);
    let waits = beside(&board, Board::hears_the_end);
    assert_eq!(board.stop(None, None), (Over::Stopped, false));
    assert_eq!(waits.join().unwrap(), Over::Stopped);
    let all = [Command::Kill(0), Command::Kill(1), Command::Stop];
    assert_eq!(
        kernel.join().unwrap(),
        all,
        "each program is killed before the stop"
    );
}
/// The kernel is up, and hangs with its interrupts off. Its CPU still leaves once it is kicked.
fn a_kernel_that_never_asks() {
    let board = Board::new(1);
    let cpu = beside(&board, |board| {
        board.sleeps();
        board.leaves()
    });
    let waits = beside(&board, Board::hears_the_end);
    let time = runs(&board);
    // A CPU that is in the guest always leaves, so nobody needs a clock for that.
    assert_eq!(board.stop(Some(Clock), None), (Over::Late, false));
    assert_eq!(waits.join().unwrap(), Over::Late);
    for it in [cpu, time] {
        it.join().unwrap()
    }
}
/// Either is right, but all hear the same.
fn an_answer_as_the_time_is_up() {
    let board = Board::new(1);
    let kernel = beside(&board, |board| (board.kernel(), board.hears_the_end()));
    let time = runs(&board);
    // The same clock for the CPUs. So there is no time at all for them, and that's the hardest case.
    let (over, _) = board.stop(Some(Clock), Some(Clock));
    let (heard, other) = kernel.join().unwrap();
    assert_eq!(over, other, "two hear of different ends");
    if over == Over::Stopped {
        assert_eq!(heard.last(), Some(&Command::Stop))
    }
    time.join().unwrap();
    assert_eq!(board.hears_the_end(), over, "the end has changed");
}
/// One CPU leaves. The other one's thread is in the host, which waits for a disk, so no kick reaches it. It comes back after the stop has
/// returned, and still has a request to bring.
fn a_cpu_that_the_host_keeps() {
    let board = Board::new(2);
    let disk = Arc::new((Mutex::new(false), Condvar::new()));
    let its = disk.clone();
    let kept = beside(&board, move |board| {
        let mut there = its.0.lock().unwrap();
        while !*there {
            there = its.1.wait(there).unwrap();
        }
        drop(there);
        board.asks();
        board.leaves()
    });
    let other = beside(&board, |board| {
        board.sleeps();
        board.leaves()
    });
    let waits = beside(&board, Board::hears_the_end);
    let time = runs(&board);
    let (over, _) = board.stop(Some(Clock), Some(Clock));
    assert_eq!(over, Over::Stuck);
    assert_eq!(waits.join().unwrap(), Over::Stuck);
    *disk.0.lock().unwrap() = true;
    disk.1.notify_all();
    for it in [kept, other, time] {
        it.join().unwrap()
    }
    assert_eq!(board.hears_the_end(), Over::Stuck, "the end has changed");
}
/// Whoever kills a program goes away, and the kernel does it later. The other program goes on, and so does the machine.
fn a_kill_that_takes_too_long() {
    let board = Board::new(1);
    let kernel = beside(&board, |board| {
        // It asks, hears of the kill, does it, and asks again. Then it goes on, with nothing more to hear.
        board.asks();
        let heard = board.next();
        board.asks();
        heard
    });
    let time = runs(&board);
    let killed = board.kill(0, Some(Clock));
    assert!(
        matches!(killed, Killed::Done | Killed::NotYet),
        "a kill has ended the machine"
    );
    let heard = kernel.join().unwrap();
    time.join().unwrap();
    let now = board.now();
    assert!(
        !now.late && now.over.is_none(),
        "a kill that took too long has ended the machine"
    );
    assert_eq!(heard, Some(Command::Kill(0)));
    let [its, other] = &now.programs;
    assert!(its.killed, "the kill was forgotten");
    assert!(
        its.let_go,
        "the program's end waits for whoever reads its pipe"
    );
    assert!(
        !other.killed && !other.let_go,
        "the other program was killed too"
    );
}
/// Both come back without a clock. The kernel hears of each program once.
fn a_kill_beside_a_stop() {
    let board = Board::new(1);
    let kernel = beside(&board, Board::kernel);
    let kills = beside(&board, |board| board.kill(0, None));
    assert_eq!(board.stop(None, None), (Over::Stopped, false));
    let killed = kills.join().unwrap();
    assert!(
        matches!(killed, Killed::Done | Killed::Over(Over::Stopped)),
        "{killed:?}"
    );
    let all = [Command::Kill(0), Command::Kill(1), Command::Stop];
    assert_eq!(
        kernel.join().unwrap(),
        all,
        "each program is killed before the stop"
    );
}
/// Program 0 renames a file on the host, and the machine is to stop. The kernel halts only once the host has answered, and the host may
/// take longer than the stop has time.
fn a_change_on_its_way() {
    let board = Board::new(1);
    board.now().change = Change::OnItsWay;
    let kernel = beside(&board, |board| {
        board.asks();
        while let Some(command) = board.next() {
            if command == Command::Stop {
                // Its program is killed, and waits for the answer all the same. Or the CPU is kicked.
                let answered =
                    |now: &mut Now| (now.change != Change::OnItsWay || now.late).then_some(());
                let _either = board.wait(None, answered);
                break;
            }
            board.asks();
        }
        board.leaves()
    });
    let host = beside(&board, |board| {
        let mut now = board.now();
        assert_ne!(now.change, Change::GivenUp, "the time gave up a change");
        now.change = Change::Done;
        // Nobody may be left to hear it, and the change has still happened.
        board.changed.notify_all();
    });
    let time = runs(&board);
    let (over, on_its_way) = board.stop(Some(Clock), None);
    let is_there = board.now().change != Change::OnItsWay;
    assert!(
        is_there || on_its_way,
        "nobody hears that a change is still on its way"
    );
    if over == Over::Stopped {
        assert!(!on_its_way, "the kernel has halted before the answer");
    }
    for it in [kernel, host, time] {
        it.join().unwrap()
    }
    assert_eq!(board.now().change, Change::Done);
}

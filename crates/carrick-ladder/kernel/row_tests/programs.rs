//! Rows about programs: what they call, how they lose their CPU, and what ends them.
use super::{
    BEGAN_ON, Does, EXITS_LATER, FAULTED, FIRST, GOES_ON, HAS_SET, HAS_STAYED, KILLED, Machine,
    NOBODY_STAYS, NOBODYS, NOWHERE, OUT_OF_MEMORY, RANG, RING, RUNS_ON, Row, SEVEN, SLEEP,
    SLEPT_ON, WELL, WHO_DOESNT, WHO_EXITS, WHO_IS_ABOUT_TO, WHO_STAYS, last_event, late, loiter,
    record, round_done, rounds, rounds_done, shared, spin_until, spin_until_or, trace_of, turn,
};
use carrick_arch::Arch;
use carrick_kernel::{Kill, Process, Thread};
use carrick_ladder::one_each::Cpu;
use carrick_mem::Ref;
use carrick_sync::{Ticks, Until};
use carrick_wire::{Event, How, StartError, WakeKind};
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};

/// Whether `test` is one of these. Then it has passed.
pub fn row(row: &mut Row<'_, '_, '_>, test: &str) -> bool {
    match test {
        "nothing_is_left_after_a_program" => row.nothing_is_left_after_a_program(),
        "two_programs_pass_a_token" => row.two_programs_pass_a_token(),
        "a_fault_ends_only_its_program" => row.a_fault_ends_only_its_program(),
        "a_program_keeps_its_registers" => row.a_program_keeps_its_registers(),
        "a_deadline_passes_while_a_program_runs" => row.a_deadline_passes_while_a_program_runs(),
        "a_kill_ends_a_program" => row.a_kill_ends_a_program(),
        "a_kill_finds_a_program_at_its_new_cpu" => row.a_kill_finds_a_program_at_its_new_cpu(),
        "killed_programs_leave_the_token" => row.killed_programs_leave_the_token(),
        "a_call_ends_its_own_program" => row.a_call_ends_its_own_program(),
        "the_first_to_end_a_process_wins" => row.the_first_to_end_a_process_wins(),
        "an_alert_reaches_a_program" => row.an_alert_reaches_a_program(),
        "a_call_sets_a_time" => row.a_call_sets_a_time(),
        _ => return false,
    }
    true
}

/// Who ends a process first, in one round of `the_first_to_end_a_process_wins`.
///
/// Where one of them surely comes first, the program stays in its call until all of them have come. If it left, the process could be over before
/// the second one, and that one couldn't win any more.
#[derive(Clone, Copy)]
enum Sort {
    /// A kill. The program goes on in its call, and only leaves.
    KillThenItLeaves,
    /// A kill. The program goes on in its call, and exits there all the same.
    KillThenItExits,
    ExitThenKill,
    /// Nobody knows. The kill aims at the exit itself.
    BothAim,
    /// Nobody knows. The kill comes at any moment from the program's last call until it has long gone.
    AtAnyMoment,
}
impl Sort {
    fn aims(self) -> bool {
        matches!(self, Sort::BothAim)
    }
}
/// The sorts by turns. The last one has the most, because it goes through all moments.
const ROUNDS: [Sort; 9] = [
    Sort::KillThenItLeaves,
    Sort::ExitThenKill,
    Sort::BothAim,
    Sort::BothAim,
    Sort::AtAnyMoment,
    Sort::AtAnyMoment,
    Sort::AtAnyMoment,
    Sort::AtAnyMoment,
    Sort::KillThenItExits,
];

impl Row<'_, '_, '_> {
    fn nothing_is_left_after_a_program(&mut self) {
        for n in 0..rounds() {
            // By turns, or a kernel that never gives a stack back would run out of memory before the end.
            if n % 2 == 0 {
                self.together([
                    Does::Pass(0, 3),
                    Does::Pass(1, 3),
                    Does::End(StartError::NoMemory),
                ]);
            } else {
                self.toys([toy!("toy_keeps"), toy!("toy_lost"), toy!("toy_keeps")]);
            }
            round_done();
        }
    }

    fn two_programs_pass_a_token(&mut self) {
        let ends = self.toys([toy!("toy_token"); 2]);
        assert_eq!(ends, [WELL; 2], "how the programs left");
    }
    /// The other two pass a token all the while.
    fn a_fault_ends_only_its_program(&mut self) {
        // First each alone, so that there is a CPU for us if nobody hears of the fault.
        for code in [toy!("toy_lost"), toy!("toy_undefined")] {
            let process = self.toy(code);
            assert_eq!(self.end_in_time(&process), FAULTED, "how the program left");
        }
        while rounds_done() < rounds() {
            let ends = self.toys([
                toy!("toy_keeps"),
                toy!("toy_lost"),
                toy!("toy_undefined"),
                toy!("toy_keeps"),
            ]);
            assert_eq!(
                ends,
                [WELL, FAULTED, FAULTED, WELL],
                "how the programs left"
            );
        }
    }
    fn a_program_keeps_its_registers(&mut self) {
        while rounds_done() < rounds() {
            let ends = self.toys([toy!("toy_keeps"); 2]);
            for left in ends {
                // 2 while it ran, and 3 if they were another's when it began.
                let anothers = left.how == How::Exited && matches!(left.code, 2 | 3);
                assert!(!anothers, "a program has another's registers: {left:?}");
                assert_eq!(left, WELL, "a program doesn't find what it has left");
            }
        }
    }
    /// We sleep until some time, and our CPU takes a program meanwhile, which goes on until we're back. So
    /// nobody but that program's own thread could hear the alarm. And that rings too early at first. Somebody keeps the
    /// other CPU until the program runs, or that would take it. Once we're back, the program may go there.
    fn a_deadline_passes_while_a_program_runs(&mut self) {
        let mut latest = 0;
        // Half a millisecond is enough to load a program on a real CPU, but not on every soft one.
        let mut ahead = record().counter_hz / 2_000;
        for _ in 0..rounds() {
            loop {
                shared().out[1].fetch_add(1, Relaxed);
                let keeper = self.keep_a_cpu();
                // Or it would end at its first call, and nothing would run while we sleep.
                self.give_turn_to(NOBODYS);
                let process = self.launch(Does::Calls);
                let here = Cpu::cpu().id.0;
                let deadline = Ticks(Cpu::now().0 + ahead);
                self.sleep_until(deadline);
                let late = late(deadline);
                let there = BEGAN_ON.load(Relaxed);
                self.let_go();
                self.give_turn_to(0);
                assert_eq!(self.end_of(&process), SEVEN);
                self.end_of(&keeper);
                if there != NOWHERE {
                    assert_eq!(there, here, "a CPU that somebody keeps has taken it");
                    latest = latest.max(late);
                    break;
                }
                ahead = (2 * ahead).min(record().counter_hz / 20)
            }
            round_done();
        }
        shared().out[4].store(latest * 1_000_000 / record().counter_hz, Relaxed);
    }

    /// Wherever it is when the kill comes. In every second round one computes for certain by then. Without that, the
    /// first kill to meet one that computes was anywhere from the 1st to the 319th, so a run could be over before it.
    fn a_kill_ends_a_program(&mut self) {
        for n in 0..rounds() {
            // It waits for the token, which nobody else will ever pass on.
            let waits = self.toy(toy!("toy_passes"));
            self.has_loaded(&waits);
            self.kill(&waits, n);
            // It never calls, so only an interrupt gets its CPU back.
            let computes = self.toy(toy!("toy_spins"));
            self.has_loaded(&computes);
            if n % 2 == 0 {
                the_other_cpu_computes();
                let other = 1 - Cpu::cpu().id.0;
                self.kill_and_check_rung(
                    &computes,
                    other,
                    n,
                    "the kill did not ring the computing CPU",
                );
            } else {
                self.kill_it_computes(&computes, n);
            }
            // It loads, and waits meanwhile.
            let loads = self.launch(Does::SleepOnce);
            self.wait_for_turn(FIRST);
            self.give_turn_to(NOBODYS);
            self.kill(&loads, n);
            let loaded = loads.loaded(self.at, self.me, Until::default());
            let loaded = loaded.expect("nobody kills the first thread");
            assert_eq!(loaded, Err(StartError::Killed));
            // Perhaps it hasn't even begun.
            let new = self.toy(toy!("toy_spins"));
            self.kill_it_computes(&new, n);
            round_done();
        }
    }
    /// After a while that is different in each round.
    fn kill(&mut self, process: &Process<Machine>, n: u32) {
        loiter(n as i32 % 64 * 64);
        process.end(self.at, Kill::Asked);
        assert_eq!(self.end_of(process), KILLED, "how a killed program ended");
    }
    /// The same for a program that may be computing.
    fn kill_it_computes(&mut self, process: &Process<Machine>, n: u32) {
        loiter(n as i32 % 64 * 64);
        process.end(self.at, Kill::Asked);
        assert_eq!(
            self.end_in_time(process),
            KILLED,
            "how a killed program ended"
        );
    }
    /// Kills a program already computing on `other`, asserts at the kill itself that `other` was
    /// rung (so a leftover alarm cannot mask a missing or misdirected nudge), and still checks
    /// that the program ends in time.
    fn kill_and_check_rung(&mut self, process: &Process<Machine>, other: u32, n: u32, msg: &str) {
        loiter(n as i32 % 64 * 64);
        let before = trace_heads();
        process.end(self.at, Kill::Asked);
        let after = trace_heads();
        assert!(rung_between(before, after, other), "{msg}");
        assert_eq!(
            self.end_in_time(process),
            KILLED,
            "how a killed program ended"
        );
    }
    /// It sleeps on our CPU, goes on at the other one, and computes there. So nobody gets it back but an
    /// interrupt at its new CPU. In every second round we assert at the kill itself that its new CPU was
    /// rung (even if a leftover alarm rescues the round), and in the others the kill may come just before
    /// it enters user mode.
    ///
    /// Somebody keeps a CPU until it sleeps. So we can only wake where it has slept.
    ///
    /// An alarm of the other CPU may bring the program back too, whether the kill finds it or not: a CPU that goes to sleep keeps its
    /// alarm (#5275). So its end proves nothing, and only the look at the kill does.
    fn a_kill_finds_a_program_at_its_new_cpu(&mut self) {
        for n in 0..rounds() {
            let keeper = self.keep_a_cpu();
            let process = self.launch(Does::SleepAndCompute);
            self.wait_for_turn(FIRST);
            let here = Cpu::cpu().id.0;
            assert_eq!(
                SLEPT_ON.load(Relaxed),
                here,
                "we woke on a CPU that somebody keeps"
            );
            self.let_go();
            self.give_turn_to(0);
            // We keep our CPU, so only the other one can take it.
            spin_until(|| RUNS_ON.load(Acquire) != NOWHERE);
            assert_ne!(RUNS_ON.load(Relaxed), here, "it hasn't moved");
            if n % 2 == 0 {
                the_other_cpu_computes();
                let other = 1 - Cpu::cpu().id.0;
                self.kill_and_check_rung(
                    &process,
                    other,
                    n,
                    "the kill did not ring the program's new CPU",
                );
            } else {
                self.kill_it_computes(&process, n);
            }
            self.end_of(&keeper);
            self.give_turn_to(NOBODYS);
            round_done();
        }
    }
    /// Three programs on two CPUs pass a token when the kills come. One may just have got it, or be the next.
    fn killed_programs_leave_the_token(&mut self) {
        for n in 0..rounds() {
            let all = [(); 3].map(|()| self.toy(toy!("toy_passes")));
            all.iter().for_each(|process| self.has_loaded(process));
            loiter(n as i32 % 256 * 16);
            for process in &all {
                process.end(self.at, Kill::Asked)
            }
            for process in &all {
                assert_eq!(self.end_of(process), KILLED, "how a killed program ended");
            }
            round_done();
        }
        // None of them has taken it along.
        let ends = self.toys([toy!("toy_keeps"); 2]);
        assert_eq!(ends, [WELL; 2], "how the programs left");
    }
    /// A kill, and its own exit: see [`Sort`]. Two kills come, a plain one and one for want of memory. By turns one of them is the first.
    fn the_first_to_end_a_process_wins(&mut self) {
        // Far more than a call takes, and far less than a round may take.
        const MOST: i32 = 1 << 20;
        // An odd number, so that each of them gets either kill as the first in the end.
        const MOMENTS: i32 = 255;
        // How long we wait with our kill. If it's less than 0, the program waits with its exit.
        let mut aim = 0;
        let mut swept = 0;
        for n in 0..rounds() {
            // Or it would end at its first call.
            self.give_turn_to(NOBODYS);
            let process = self.launch(Does::Calls);
            self.has_loaded(&process);
            // It may have given way to us, and the kill would come before its first call. We keep our CPU, so it
            // calls at the other one.
            let here = Cpu::cpu().id.0;
            RUNS_ON.store(here, Relaxed);
            spin_until(|| RUNS_ON.load(Relaxed) != here);
            let sort = ROUNDS[n as usize % ROUNDS.len()];
            // Both kills come each time. In every second round of a sort the other one is the first. Only where the two aim at each other is it
            // always the plain one, because the aim goes by whether that one has won.
            let kills = [(Kill::Asked, KILLED), (Kill::OutOfMemory, OUT_OF_MEMORY)];
            let [one, other] = kills;
            let is_turned = n as usize / ROUNDS.len() % 2 == 1 && !sort.aims();
            let kills = if is_turned { [other, one] } else { kills };
            let killed = kills[0].1;
            let (first, stays) = match sort {
                Sort::KillThenItLeaves => (Some(killed), WHO_DOESNT),
                Sort::KillThenItExits => (Some(killed), WHO_IS_ABOUT_TO),
                Sort::ExitThenKill => (Some(SEVEN), WHO_EXITS),
                Sort::BothAim | Sort::AtAnyMoment => (None, NOBODY_STAYS),
            };
            let aims = sort.aims();
            let waits = if first.is_some() {
                0
            } else if aims {
                aim
            } else {
                swept = (swept + 1) % MOMENTS;
                swept * 16
            };
            EXITS_LATER.store((-waits).max(0), Relaxed);
            HAS_STAYED.store(false, Relaxed);
            WHO_STAYS.store(stays, Release);
            if stays != WHO_DOESNT {
                self.give_turn_to(0)
            }
            if first.is_some() {
                spin_until(|| HAS_STAYED.load(Acquire))
            } else {
                loiter(waits)
            }
            for (why, _) in kills {
                process.end(self.at, why)
            }
            WHO_STAYS.store(NOBODY_STAYS, Release);
            let end = self.end_of(&process);
            assert!(
                first.map_or([killed, SEVEN].contains(&end), |first| end == first),
                "the first one to end it hasn't won: {end:?}"
            );
            if aims {
                // The other one comes a bit earlier next time, so they meet on every machine.
                let bit = aim.abs() / 4 + 16;
                let (who, next) = if end == KILLED {
                    (1, aim + bit)
                } else {
                    (4, aim - bit)
                };
                shared().out[who].fetch_add(1, Relaxed);
                aim = next.clamp(-MOST, MOST)
            }
            // It's over, and stays so.
            process.end(self.at, Kill::OutOfMemory);
            assert_eq!(self.end_of(&process), end, "it has ended twice");
            round_done();
        }
    }
    fn an_alert_reaches_a_program(&mut self) {
        for n in 0..rounds() {
            // Its program never calls, so only an interrupt gets it here.
            let (process, thread) = self.listener(false);
            thread.post(self.at, RING);
            self.wait_for_turn(FIRST);
            self.kill_it_computes(&process, n);
            // Its role is still busy with an alert when the kill comes.
            let (process, thread) = self.listener(true);
            thread.post(self.at, SLEEP);
            self.wait_for_turn(FIRST);
            self.kill(&process, n);
            round_done();
        }
    }
    fn listener(&mut self, calls: bool) -> (Ref<Process<Machine>>, Ref<Thread<Machine>>) {
        GOES_ON.store(true, Relaxed);
        self.give_turn_to(NOBODYS);
        let process = self.launch(Does::Listen(calls));
        self.has_loaded(&process);
        let thread = turn().with(self.at, |turn, _| turn.1.take());
        (process, thread.expect("it has left itself there"))
    }
    /// A program's first call has an object wait for a time, and the program computes until long after that.
    fn a_call_sets_a_time(&mut self) {
        for n in 0..rounds() {
            RANG.store(false, Relaxed);
            HAS_SET.store(false, Relaxed);
            let process = self.launch(Does::SetsATime(n % 3));
            assert_eq!(self.end_of(&process), WELL);
            round_done();
        }
        let tried = shared().out[1].load(Relaxed);
        assert!(tried > 0, "whoever has set a time doesn't try for a lock");
    }
    /// A program's first call has an object wait for a time, and that one ends the program: on the call's way
    /// back, or while it computes. Whoever ends it is on its own CPU, so nobody sends an interrupt.
    fn a_call_ends_its_own_program(&mut self) {
        for n in 0..rounds() {
            HAS_SET.store(false, Relaxed);
            let process = self.launch(Does::SetsItsEnd(n % 3));
            assert_eq!(self.end_of(&process), KILLED, "how a killed program ended");
            round_done();
        }
    }
}

/// Returns once a program computes on the CPU that isn't ours, and nothing but an interrupt gets it out any more. There
/// are two CPUs, and we keep ours meanwhile. It must be a program without calls and faults, as `toy_spins` is, or it
/// would look at its word again by itself.
fn the_other_cpu_computes() {
    let other = 1 - Cpu::cpu().id.0;
    let computes = || last_event(other) == Event::EnterUser as u32;
    spin_until_or("a program has loaded, and never computes", computes)
}

fn trace_heads() -> [u64; 2] {
    [
        trace_of(0).next.load(Acquire),
        trace_of(1).next.load(Acquire),
    ]
}

/// True if `nudge` wrote `Event::Wake(cpu, WakeKind::Nudge)` on either CPU's trace ring between `before` and `after`.
fn rung_between(before: [u64; 2], after: [u64; 2], cpu: u32) -> bool {
    for src in 0..2u32 {
        let ring = trace_of(src);
        let len = ring.entries.len();
        let mut idx = before[src as usize];
        let end = after[src as usize];
        while idx < end {
            let entry = &ring.entries[idx as usize % len];
            if entry.event.load(Relaxed) == Event::Wake as u32
                && entry.a.load(Relaxed) == cpu as u64
                && entry.b.load(Relaxed) == WakeKind::Nudge as u64
            {
                return true;
            }
            idx += 1;
        }
    }
    false
}

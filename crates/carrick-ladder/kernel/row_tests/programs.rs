//! Rows about programs: what they call, how they lose their CPU, and what ends them.
use super::{
    BEGAN_ON, Does, FAULTED, FIRST, GOES_ON, HAS_SET, IS_KEPT, KILLED, Machine, NOBODYS, NOWHERE,
    RANG, RING, RUNS_ON, Row, SEVEN, SLEEP, SLEPT_ON, WELL, last_event, late, loiter, record,
    round_done, rounds, rounds_done, shared, spin_until, spin_until_or, trace_of, turn,
};
use carrick_arch::Arch;
use carrick_kernel::{Kill, Process, Thread};
use carrick_ladder::one_each::Cpu;
use carrick_mem::Ref;
use carrick_sync::{Ticks, Until};
use carrick_wire::{Event, How, StartError};
use core::sync::atomic::Ordering::{Acquire, Relaxed};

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
        "a_pocket_of_a_cpu_that_computes" => row.a_pocket_of_a_cpu_that_computes(),
        _ => return false,
    }
    true
}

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
                spin_until(|| IS_KEPT.load(Acquire));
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
                self.end_of(&keeper);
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
                self.end_of(&keeper);
            }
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
    /// A kill, and its own exit.
    fn the_first_to_end_a_process_wins(&mut self) {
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
            self.give_turn_to(0);
            loiter(n as i32 % 256 * 16);
            process.end(self.at, Kill::Asked);
            process.end(self.at, Kill::OutOfMemory);
            let end = self.end_of(&process);
            match end {
                KILLED => shared().out[1].fetch_add(1, Relaxed),
                SEVEN => shared().out[4].fetch_add(1, Relaxed),
                _ => panic!("the first one to end it hasn't won: {end:?}"),
            };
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
    /// One CPU computes in user mode (`toy_spins`) while holding pages in its pocket; the other
    /// CPU drains every free frame, proving the computing CPU answers `Arch::wake` and empties its
    /// pocket, every handed-out frame reads all zeros, and no frame is refused while one rests in
    /// a pocket.
    fn a_pocket_of_a_cpu_that_computes(&mut self) {
        const MOST: usize = 40_000;
        struct Taken(core::cell::UnsafeCell<[Option<carrick_mem::Counted<Machine>>; MOST]>);
        // SAFETY: only the first thread uses it.
        unsafe impl Sync for Taken {}
        static TAKEN: Taken = Taken(core::cell::UnsafeCell::new([const { None }; MOST]));
        struct Seen(core::cell::UnsafeCell<[u8; 4096]>);
        // SAFETY: only the first thread uses it.
        unsafe impl Sync for Seen {}
        static PAGE_SEEN: Seen = Seen(core::cell::UnsafeCell::new([1; 4096]));

        let frames = &<Machine as carrick_mem::Sys>::memory().frames;
        let out_now = || {
            super::left(
                carrick_wire::Count::FrameOut,
                carrick_wire::Count::FrameBack,
            )
        };
        let other = 1 - Cpu::cpu().id.0;
        let cap = carrick_kernel::POCKET_CAP as u64;
        // Wait for the other CPU to sleep (so its pocket is empty) before recording the baseline.
        spin_until(|| last_event(other) == Event::Idle as u32);
        let settled = out_now() + frames.free(&mut self.at.lend()).0 as u64;
        let (mut met, mut most) = (0u64, 0u64);
        for n in 0..rounds() {
            // Wait until both the other CPU sleeps and every page freed by the previous round has
            // finished coming back, so `own` reflects only the kernel's own heap frames.
            spin_until(|| {
                last_event(other) == Event::Idle as u32
                    && out_now() + frames.free(&mut self.at.lend()).0 as u64 == settled
            });
            let own = frames.all().0 as u64 - settled;
            let computes = self.toy(toy!("toy_spins"));
            self.has_loaded(&computes);
            the_other_cpu_computes();
            let out = out_now();
            let seen = frames.free(&mut self.at.lend()).0 as u64;
            let there = frames.all().0 as u64 - out - own;
            let rests = there.saturating_sub(seen);
            if rests > 0 && rests <= cap {
                met += 1;
                most = most.max(rests);
            }
            // SAFETY: only the first thread uses `TAKEN` and `PAGE_SEEN`.
            let taken = unsafe { &mut *TAKEN.0.get() };
            // SAFETY: as above.
            let first = unsafe { &mut *PAGE_SEEN.0.get() };
            let mut many = 0;
            while let Ok(frame) = frames.take(self.at) {
                first.fill(1);
                frame.bytes().copy_to(first);
                assert!(first.iter().all(|byte| *byte == 0), "old bytes");
                first.fill(0xA5);
                frame.bytes().copy_from(first); // so that all of them are used next time
                taken[many] = Some(frame);
                many += 1;
            }
            let after = out_now();
            assert_eq!(
                after,
                frames.all().0 as u64 - own,
                "refused while pages lay in a pocket"
            );
            assert!(many as u64 >= there, "fewer than there were");
            for one in &mut taken[..many] {
                *one = None
            }
            self.kill_it_computes(&computes, n);
            round_done();
        }
        shared().out[1].store(met, Relaxed);
        shared().out[2].store(most, Relaxed);
        assert!(met > 0, "no pocket had anything");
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

/// True if `nudge` wrote `Event::Wake(cpu, 1)` on either CPU's trace ring between `before` and `after`.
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
                && entry.b.load(Relaxed) == 1
            {
                return true;
            }
            idx += 1;
        }
    }
    false
}

//! Rows about threads, the times that they wait for, and how a process loads and ends.
use super::{
    AIM, BUSY, BUSY_CPUS, BUSY_FOR, Does, ENDED, FIRST, HAS_ASKED, IS_KEPT, LEFT_BELL, MOST_TURNS,
    Machine, NOBODY, NOBODYS_TIME, OURS, ROW, Row, TAKEN_BACK, last_event, late, left, record,
    ring_at, round_done, rounds, shared, spin_until, spin_until_or, takes_a_busy_lock, total,
    trace_of, turn,
};
use carrick_arch::{Arch, CpuId, KernelStack, PAGE, Pages};
use carrick_kernel::{Launch, drain_here};
use carrick_ladder::{
    hoard::{ENOUGH, Free, Hoard, SIZES},
    one_each::Cpu,
};
use carrick_mem::{Array, Bytes, Counted, Sys};
use carrick_sync::{Keep, Platform, SpinLock, Ticks, Until};
use carrick_wire::{Count, End, Event, How, StartError, bytes_of};
use core::{
    cell::Cell,
    hint::spin_loop,
    ptr::{self, null_mut},
    sync::atomic::Ordering::{Acquire, Relaxed, Release},
};

/// Whether `test` is one of these. Then it has passed.
pub fn row(row: &mut Row<'_, '_, '_>, test: &str) -> bool {
    match test {
        "each_cpu_ran_a_thread" => (1..rounds()).for_each(|_| row.each_cpu_runs_one()),
        "two_threads_pass_a_token" => row.two_threads_pass_a_token(),
        "a_sleeping_cpu_is_woken_once" => row.a_sleeping_cpu_is_woken_once(),
        "a_load_that_fails_ends_the_process" => row.a_load_that_fails_ends_the_process(),
        "a_launch_without_memory" => row.a_launch_without_memory(),
        "a_process_ends_in_order" => row.a_process_ends_in_order(),
        "a_panic_is_recorded" => row.together([Does::Panic, Does::End(StartError::BadProgram)]),
        "a_wait_ends_in_time_on_an_idle_cpu" => row.a_wait_ends_in_time_on_an_idle_cpu(),
        "an_earlier_time_moves_the_alarm" => row.an_earlier_time_moves_the_alarm(),
        "a_busy_lock_is_left_to_whoever_waits" => row.a_busy_lock_is_left_to_whoever_waits(),
        "a_time_that_is_taken_back_keeps_nobody" => row.a_time_that_is_taken_back_keeps_nobody(),
        "a_time_on_another_cpus_clock" => row.together([0, 1].map(Does::SharesAClock)),
        "an_idle_machine_fills_stock_and_rests" => row.an_idle_machine_fills_stock_and_rests(),
        "allocations_wake_a_sleeping_cpu_to_refill" => {
            row.allocations_wake_a_sleeping_cpu_to_refill()
        }
        "stock_changes_no_refusal_limit" => row.stock_changes_no_refusal_limit(),
        "ready_memory_zero_does_no_stock_work" => row.ready_memory_zero_does_no_stock_work(),
        _ => return false,
    }
    true
}

impl Row<'_, '_, '_> {
    fn two_threads_pass_a_token(&mut self) {
        let times = rounds().div_ceil(4);
        // The first is woken just while it goes to sleep: see `AIM`.
        self.together([Does::Pass(0, times), Does::PassAwake(1, times)]);
        // Here one CPU does nearly all of it. The other wakes, and finds nothing.
        self.together([Does::Pass(0, times), Does::Pass(1, times)]);
    }
    /// We never sleep, and the other CPU has nothing but a program that waits for us. So each time that we let it go on, its CPU
    /// sleeps, and it takes one wake. While another program keeps that CPU, it takes none. Nobody wakes anybody for us.
    fn a_sleeping_cpu_is_woken_once(&mut self) {
        // Those before it have gone, and the other CPU sleeps.
        self.wait_for_stacks(OURS);
        let there = 1 - Cpu::cpu().id.0;
        let is_asleep = || last_event(there) == Event::Idle as u32;
        let written = || trace_of(there).next.load(Acquire);
        // It wakes, finds nothing to do, and sleeps again. That also happens if it was woken for a thread, and another
        // CPU has taken that one first.
        let looks_again = || {
            spin_until(is_asleep);
            let before = written();
            Cpu::wake(CpuId(there));
            spin_until(|| written() != before && is_asleep())
        };
        // The turn is ours at first. Or the program would take one that nobody has given it, and be gone before the last round.
        self.give_turn_to(1);
        looks_again();
        let other = self.launch(Does::Pass(0, rounds() + 1));
        // It waits for its turn before we give it one. That its CPU sleeps doesn't say so: it may not have come yet.
        spin_until(|| HAS_ASKED.load(Acquire));
        for round in 0..rounds() {
            if round % 2 == 1 {
                looks_again()
            }
            spin_until(is_asleep);
            let wakes = self.wakes_for_a_turn(|_| {});
            assert!(
                wakes == 1,
                "{wakes} wakes for one thread, and its CPU was asleep"
            )
        }
        spin_until(is_asleep);
        let keeper = self.keep_a_cpu();
        spin_until(|| IS_KEPT.load(Acquire));
        let wakes = self.wakes_for_a_turn(Self::let_go);
        assert!(wakes == 0, "{wakes} wakes for one thread, and no CPU slept");
        self.end_of(&keeper);
        self.end_of(&other);
    }
    /// Gives program 0 its turn, and waits until that is ours again. Says how many wakes there were meanwhile.
    fn wakes_for_a_turn(&mut self, and_then: impl FnOnce(&mut Self)) -> u64 {
        let before = total(Count::Wake);
        self.give_turn_to(0);
        and_then(self);
        spin_until(|| turn().try_now(self.at, &1).is_some());
        total(Count::Wake) - before
    }
    fn a_load_that_fails_ends_the_process(&mut self) {
        for _ in 0..rounds() {
            for (why, how) in [
                (StartError::NoMemory, How::OutOfMemory),
                (StartError::BadProgram, How::Killed),
                (StartError::SharedPage, How::Killed),
                (StartError::Killed, How::Killed),
            ] {
                let process = self.launch(Does::End(why));
                let loaded = process.loaded(self.at, self.me, Until::default());
                assert_eq!(loaded.expect("nobody kills the first thread"), Err(why));
                assert_eq!(self.end_of(&process), End { how, code: 0 });
            }
            let nobody = self.try_to_launch(NOBODY, &[]);
            assert_eq!(nobody.err(), Some(StartError::NoPersonality));
            round_done();
        }
    }
    /// It fails at each place where it can, and `quiet` sees whether it has left anything behind.
    fn a_launch_without_memory(&mut self) {
        self.wait_for_stacks(OURS);
        let mut all = Hoard::<Machine>::new(self.at, record().ram_len);
        // A frame for its space, one for each page of its stack, and one for the table that maps those.
        let frames = 1 + KernelStack::PAGES + 1;
        for few in 0..frames {
            all.leave(self.at, Free::Apart(few), Some(0), None);
            let failed = self.launch_or_fail();
            assert!(failed.is_some(), "with {few} frames it doesn't fail");
        }
        all.leave(self.at, Free::Apart(frames), Some(0), None);
        assert_eq!(self.launch_or_fail(), None, "it needs no more");

        // The rest are pieces of the heap, of any size. One that is missing isn't missed if there is a frame
        // to cut. The space takes the only one. The stack comes last, and there is a spare one.
        let mut places = 0;
        for frames in [0, 1] {
            for size in 0..SIZES {
                for few in 0..ENOUGH {
                    all.leave(self.at, Free::Apart(frames), Some(1), Some((size, few)));
                    places |= self.launch_or_fail().map_or(0, |place| 1 << place);
                }
            }
        }
        // Its payload, and what all who have that share; both roles, the container, the space's frame and the space, the
        // process, its place in the container, and the thread.
        assert_eq!(
            places, 0b11_1111_1111,
            "a launch has failed at these places"
        );
        all.give_back(self.at);
        round_done()
    }
    /// If it fails, says at which place: how much the launch had got by then.
    fn launch_or_fail(&mut self) -> Option<u64> {
        let stacks = left(Count::StackOut, Count::StackBack);
        let got = || total(Count::PieceOut) + total(Count::FrameOut);
        let before = got();
        let does = Does::End(StartError::BadProgram).words();
        let payload = Bytes::new(self.at, bytes_of(&does));
        let Ok(payload) = payload.and_then(|payload| payload.share(self.at)) else {
            return Some(got() - before);
        };
        let what = Launch {
            personality: ROW,
            payload,
            stdio: [None, None, None],
            image: None,
        };
        match self.kernel.launch(self.at, what) {
            Ok(process) => {
                self.end_of(&process);
                self.wait_for_stacks(stacks);
                None
            }
            Err(why) => {
                assert_eq!(why, StartError::NoMemory);
                Some(got() - before)
            }
        }
    }
    /// Each step takes note, and the slow ones wait a little before that. So if anybody could see the process
    /// closed too early, we do: the other CPU has woken us by then.
    fn a_process_ends_in_order(&mut self) {
        for _ in 0..rounds() {
            let process = self.launch(Does::EndInOrder);
            self.end_of(&process);
            let steps = ENDED.swap(0, Acquire);
            assert_eq!(steps, 1234, "it was closed after these steps");
            round_done()
        }
    }
    /// Nothing else is going on, so only the CPU's own alarm can wake anybody.
    fn a_wait_ends_in_time_on_an_idle_cpu(&mut self) {
        let bell = self.bell(true);
        let mut latest = 0;
        for n in 0..u64::from(rounds()) {
            // Up to 0.2 ms, and sometimes over before it begins.
            let deadline = || Ticks(Cpu::now().0 + record().counter_hz / 5_000 * (n % 16) / 15);
            // Once the thread itself waits for a time, and once an object does.
            let one = deadline();
            self.sleep_until(one);
            latest = latest.max(late(one));

            let other = deadline();
            ring_at(self.at, &bell, Machine::clock(), other);
            self.wait_for_turn(FIRST);
            turn().with(self.at, |turn, _| turn.0 = 0);
            latest = latest.max(late(other));
            round_done();
        }
        shared().out[1].store(latest * 1_000_000 / record().counter_hz, Relaxed);
    }
    /// Our CPU has slept, with its alarm set for later. Then we wait there for an earlier time.
    fn an_earlier_time_moves_the_alarm(&mut self) {
        let bell = self.bell(false);
        // It keeps the other CPU, and wakes us only when ours has long been asleep.
        AIM.store(20_000, Relaxed);
        let other = self.launch(Does::PassAwake(1, rounds()));
        let ms = record().counter_hz / 1_000;
        let (mut far, mut in_time, mut quickest) = (10 * ms, 0, u64::MAX);
        for _ in 0..rounds() {
            let now = Cpu::now().0;
            let (half, later) = (Ticks(now + far / 2), Ticks(now + far));
            // This CPU's. In the first round we may change ours.
            let clock = Machine::clock();
            ring_at(self.at, &bell, clock, later);
            turn().with(self.at, |turn, _| turn.0 = 1);
            self.wait_for_turn(0);
            let soon = Ticks(Cpu::now().0 + ms / 10);
            self.sleep_until(soon);
            quickest = quickest.min(late(soon));
            let is_in_time = Cpu::now() < half;
            in_time += u32::from(is_in_time);
            // Or its alarm could still be set in the next round, and wake us there.
            self.sleep_until(later);
            clock.withdraw(self.at, &bell.node);
            // The host may hold a CPU up, and nobody knows for how long. So after a round in which we came too late the
            // later time is twice as far away, and a bit less after each other one. If nobody moves the alarm, we come
            // too late each time.
            far = if is_in_time {
                (far - far / 8).max(10 * ms)
            } else {
                far * 2
            };
            assert!(
                far < 1_000 * ms,
                "an earlier time waited for the later alarm: only {in_time} were in time"
            );
        }
        self.end_of(&other);
        shared().out[1].store(in_time.into(), Relaxed);
        shared().out[4].store(quickest * 1_000 / ms, Relaxed);
        // All that time would also hide an alarm that is always late. But no host holds us up each time.
        assert!(
            quickest < 5 * ms,
            "each alarm was late, the quickest by {} us",
            quickest * 1_000 / ms
        );
    }
    /// The other CPU sleeps, and its alarm is set for a time that is far away. We take back whatever waits for that, and nobody
    /// tells that CPU. Then all is over, and `quiet` looks whether the machine has waited for the alarm.
    ///
    /// We never sleep before that. So the program is on the other CPU, and nothing wakes that one once it sleeps.
    fn a_time_that_is_taken_back_keeps_nobody(&mut self) {
        self.wait_for_stacks(OURS);
        let there = 1 - Cpu::cpu().id.0;
        let bell = self.bell(false);
        LEFT_BELL.store(bell.clone().into_raw().as_ptr(), Release);
        let other = self.launch(Does::LeavesATime);
        spin_until(|| NOBODYS_TIME.load(Acquire) != 0);
        spin_until(|| last_event(there) == Event::Idle as u32);
        self.end_of(&other);
        // SAFETY: no clock ever goes away.
        let clock = unsafe { &*bell.clock.load(Relaxed) };
        TAKEN_BACK.store(Cpu::now().0, Relaxed);
        clock.withdraw(self.at, &bell.node);
        round_done()
    }
    /// All other CPUs open a lock and want it again at once, all the while. We need it now and then.
    ///
    /// At first they only take it and open it. Later they keep it for 5 us, which is longer than anybody looks before
    /// getting in line. So when it opens, all who want it have waited for long.
    ///
    /// Every CPU counts its own waits. Only one that is further away from the others than they are from each other can
    /// be shut out, and nobody knows which one that is.
    fn a_busy_lock_is_left_to_whoever_waits(&mut self) {
        let lock = Machine::memory().keep(self.at, SpinLock::new());
        let lock: &'static SpinLock<Machine> = lock.expect("room for a lock");
        BUSY.store(ptr::from_ref(lock).cast_mut(), Release);
        // One for each of the other CPUs, because none of them ever sleeps.
        let others = [(); 3].map(|()| Cell::new(None));
        let others = &others[..record().cpus as usize - 1];
        for other in others {
            other.set(Some(self.launch(Does::KeepsALockBusy)))
        }
        while BUSY_CPUS.load(Relaxed) as usize != others.len() {
            spin_loop()
        }
        for round in 0..rounds() {
            let long = round >= rounds() / 2;
            BUSY_FOR.store(u64::from(long) * record().counter_hz / 200_000, Relaxed);
            let next = Cpu::now().0 + record().counter_hz / 20_000;
            while Cpu::now().0 < next {
                spin_loop()
            }
            takes_a_busy_lock(lock);
            round_done();
        }
        BUSY.store(null_mut(), Relaxed);
        for other in others {
            self.end_of(&other.take().expect("we have launched it"));
        }
        let most = MOST_TURNS.each_ref().map(|most| most.load(Relaxed));
        shared().out[1].store(most[0], Relaxed);
        shared().out[4].store(most[1], Relaxed);
        // A CPU is in line after 50 looks. Until then, others may have an empty lock at each of them, and one that they
        // keep ten times at most, if a look takes less than 1 us. Then each of the other three goes first once.
        let fair = most[0] <= 100 && most[1] <= 15;
        assert!(
            fair,
            "a CPU waits for a lock, and others have had it again {most:?} times"
        );
    }
    /// An idle CPU fills the initial stock of pre-touched zero frames, comes to rest once it is
    /// full, and neither CPU runs again while the whole machine sleeps.
    fn an_idle_machine_fills_stock_and_rests(&mut self) {
        self.wait_for_stacks(OURS);
        let frames = &Machine::memory().frames;
        let other = 1 - Cpu::cpu().id.0;
        let is_asleep = || last_event(other) == Event::Idle as u32;
        spin_until_or("idle CPU never finished filling initial stock", || {
            let stats = frames.stock_stats(&mut self.at.lend());
            !stats.filling && is_asleep()
        });
        // Run one short thread on `other` while we stay awake so any wake left over from the
        // initial `each_cpu_runs_one` barrier is consumed before we check that `other` stays quiet.
        let before_sync = trace_of(other).next.load(Acquire);
        let sync = self.launch(Does::End(StartError::BadProgram));
        spin_until_or("sync thread never ran on other CPU", || {
            trace_of(other).next.load(Acquire) > before_sync
                && left(Count::StackOut, Count::StackBack) == OURS
                && !frames.stock_stats(&mut self.at.lend()).filling
                && is_asleep()
        });
        self.end_of(&sync);
        let settled = frames.stock_stats(&mut self.at.lend());
        assert!(
            settled.steps.0 > 0,
            "idle CPU never claimed a stock batch: {settled:?}"
        );
        // `sync` may take a few frames out of stock after the initial `Fill -> Rest` transition,
        // leaving `ready` slightly below `target - STOCK_STEP` while staying above `target / 2`.
        assert!(
            settled.stocked.0 > 0 && settled.ready.0 >= settled.target.0 / 2,
            "idle CPU stopped below half target: {settled:?}"
        );
        assert_eq!(settled.in_flight, Pages(0), "batch left in flight");
        let trace_before = trace_of(other).next.load(Acquire);
        let five_ms = record().counter_hz / 200;
        // First stay awake on this CPU so the other CPU has no reason to wake: its trace and
        // stock steps must not move at all.
        let busy_until = Cpu::now().0 + five_ms;
        while Cpu::now().0 < busy_until {
            spin_loop();
        }
        assert_eq!(
            trace_of(other).next.load(Acquire),
            trace_before,
            "the other CPU woke up while the machine should be at rest"
        );
        // Now sleep on a timer so both CPUs enter `Event::Idle` and the entire machine rests.
        self.sleep_until(Ticks(Cpu::now().0 + five_ms));
        let after = frames.stock_stats(&mut self.at.lend());
        assert_eq!(
            after.steps, settled.steps,
            "idle CPU kept filling stock once it was full"
        );
        assert!(!after.filling, "stock resumed filling while machine rested");
        shared().out[1].store(after.steps.0, Relaxed);
        shared().out[4].store(after.stocked.0 as u64, Relaxed);
        round_done();
    }
    /// Small allocations while stock stays above half target wake nobody. Draining past half
    /// target wakes the sleeping CPU once to refill, and it returns to rest once full.
    fn allocations_wake_a_sleeping_cpu_to_refill(&mut self) {
        self.wait_for_stacks(OURS);
        let frames = &Machine::memory().frames;
        let other = 1 - Cpu::cpu().id.0;
        let is_asleep = || last_event(other) == Event::Idle as u32;
        spin_until_or("idle CPU never finished filling initial stock", || {
            let stats = frames.stock_stats(&mut self.at.lend());
            !stats.filling && is_asleep()
        });
        let before_sync = trace_of(other).next.load(Acquire);
        let sync = self.launch(Does::End(StartError::BadProgram));
        spin_until_or("sync thread never ran on other CPU", || {
            trace_of(other).next.load(Acquire) > before_sync
                && left(Count::StackOut, Count::StackBack) == OURS
                && !frames.stock_stats(&mut self.at.lend()).filling
                && is_asleep()
        });
        self.end_of(&sync);
        let before = frames.stock_stats(&mut self.at.lend());
        assert!(
            before.steps.0 > 0 && before.stocked.0 > 0 && before.ready.0 >= before.target.0 / 2,
            "initial stock did not fill: {before:?}"
        );
        let trace_before = trace_of(other).next.load(Acquire);
        let mut held: Array<Counted<Machine>, Machine> = Array::new();
        held.reserve(self.at, before.target.0)
            .expect("room for held frames");
        for _ in 0..16 {
            held.push(frames.take(self.at).expect("frame"))
                .ok()
                .expect("fits");
        }
        let small = frames.stock_stats(&mut self.at.lend());
        assert_eq!(
            small.wakes, before.wakes,
            "woke helpers while stock stayed above half target"
        );
        assert!(!small.filling, "started filling above half target");
        // Stop draining on the exact allocation that crosses `target / 2` and wakes helpers, so
        // no further allocations race against the refill.
        while frames.stock_stats(&mut self.at.lend()).wakes == before.wakes {
            held.push(frames.take(self.at).expect("frame"))
                .ok()
                .expect("fits");
        }
        let drained = frames.stock_stats(&mut self.at.lend());
        assert_eq!(
            drained.wakes.0,
            before.wakes.0 + 1,
            "helpers should be woken once per refill cycle: {drained:?}"
        );
        // Keep CPU 0 busy so only CPU 1 can wake, refill stock, and record a new `Event::Idle`.
        spin_until_or("sleeping CPU never woke to refill stock", || {
            let stats = frames.stock_stats(&mut self.at.lend());
            !stats.filling && trace_of(other).next.load(Acquire) > trace_before && is_asleep()
        });
        let after = frames.stock_stats(&mut self.at.lend());
        assert!(
            after.steps.0 > before.steps.0,
            "sleeping CPU never woke to refill stock: before={before:?} after={after:?}"
        );
        assert!(
            after.ready.0 + Cpu::STOCK_STEP.0 > after.target.0,
            "refill stopped below target: {after:?}"
        );
        assert_ne!(
            trace_of(other).next.load(Acquire),
            trace_before,
            "the other CPU never woke to refill stock"
        );
        assert_eq!(
            after.wakes.0,
            before.wakes.0 + 1,
            "helpers woke more than once during one refill cycle"
        );
        while held.pop().is_some() {}
        drain_here::<Machine>(&mut self.at.lend());
        shared().out[1].store(after.steps.0 - before.steps.0, Relaxed);
        shared().out[4].store(after.stocked.0 as u64, Relaxed);
        round_done();
    }
    /// Refusals happen at the exact same number of frames with stocked memory (and an idle CPU
    /// racing to refill) as without any untouched memory left (0 frames lost to stock).
    fn stock_changes_no_refusal_limit(&mut self) {
        self.wait_for_stacks(OURS);
        let frames = &Machine::memory().frames;
        let other = 1 - Cpu::cpu().id.0;
        let is_asleep = || last_event(other) == Event::Idle as u32;
        spin_until_or("idle CPU never finished filling initial stock", || {
            let stats = frames.stock_stats(&mut self.at.lend());
            !stats.filling && is_asleep()
        });
        let before = frames.stock_stats(&mut self.at.lend());
        assert!(
            before.stocked.0 > 0 && before.ready.0 >= before.target.0 / 2,
            "stock did not fill before drain: {before:?}"
        );
        let mut held: Array<Counted<Machine>, Machine> = Array::new();
        held.reserve(self.at, (record().ram_len / PAGE as u64) as usize)
            .expect("room for all frames");
        drain_here::<Machine>(&mut self.at.lend());
        while let Ok(frame) = frames.take(self.at) {
            held.push(frame).ok().expect("fits");
        }
        let with_stock = held.len();
        while held.pop().is_some() {}
        drain_here::<Machine>(&mut self.at.lend());
        // `frames.take` may have waited in `Line` and resumed on the other CPU, so recompute `other`.
        let other = 1 - Cpu::cpu().id.0;
        spin_until(|| last_event(other) == Event::Idle as u32);
        while let Ok(frame) = frames.take(self.at) {
            held.push(frame).ok().expect("fits");
        }
        let without_stock = held.len();
        while held.pop().is_some() {}
        drain_here::<Machine>(&mut self.at.lend());
        assert_eq!(
            with_stock, without_stock,
            "stock changed the refusal limit: {with_stock} with stock vs {without_stock} without"
        );
        shared().out[1].store(with_stock as u64, Relaxed);
        round_done();
    }
    /// With `record.ready_memory == 0`, idle CPUs do no background stock work on boot, and
    /// allocating + freeing memory wakes nobody and leaves stock empty.
    fn ready_memory_zero_does_no_stock_work(&mut self) {
        self.wait_for_stacks(OURS);
        let frames = &Machine::memory().frames;
        let other = 1 - Cpu::cpu().id.0;
        let is_asleep = || last_event(other) == Event::Idle as u32;
        spin_until_or("other CPU never went idle", is_asleep);
        // Run one short thread on `other` while we stay awake so any wake left over from the
        // initial `each_cpu_runs_one` barrier is consumed before we check that `other` stays quiet.
        let before_sync = trace_of(other).next.load(Acquire);
        let sync = self.launch(Does::End(StartError::BadProgram));
        spin_until_or("sync thread never ran on other CPU", || {
            trace_of(other).next.load(Acquire) > before_sync
                && left(Count::StackOut, Count::StackBack) == OURS
                && is_asleep()
        });
        self.end_of(&sync);
        let before = frames.stock_stats(&mut self.at.lend());
        assert!(
            before.target == Pages(0)
                && !before.filling
                && before.steps.0 == 0
                && before.wakes.0 == 0
                && before.stocked == Pages(0)
                && before.in_flight == Pages(0),
            "ready_memory(0) did stock work on boot: {before:?}"
        );
        assert!(
            !frames.wants_stock(self.at) && frames.claim_stock(&mut self.at.lend()).is_none(),
            "ready_memory(0) did stock work when asked"
        );
        let trace_before = trace_of(other).next.load(Acquire);
        let take_count = frames.all().0 / 3;
        let mut held: Array<Counted<Machine>, Machine> = Array::new();
        held.reserve(self.at, take_count)
            .expect("room for held frames");
        for _ in 0..take_count {
            held.push(frames.take(self.at).expect("frame"))
                .ok()
                .expect("fits");
        }
        let mid = frames.stock_stats(&mut self.at.lend());
        assert!(
            mid.steps.0 == 0 && mid.wakes.0 == 0 && mid.stocked == Pages(0) && !mid.filling,
            "ready_memory(0) did stock work under allocation: {mid:?}"
        );
        while held.pop().is_some() {}
        drain_here::<Machine>(&mut self.at.lend());
        let after = frames.stock_stats(&mut self.at.lend());
        assert!(
            after.steps.0 == 0 && after.wakes.0 == 0 && after.stocked == Pages(0) && !after.filling,
            "ready_memory(0) did stock work after free: {after:?}"
        );
        assert_eq!(
            trace_of(other).next.load(Acquire),
            trace_before,
            "ready_memory(0) did stock work: woke sleeping CPU"
        );
        shared().out[1].store(take_count as u64, Relaxed);
        round_done();
    }
}

//! Rows about the idle check: it finds what is forgotten, and nobody leaves while it looks.
use super::{
    AHEAD, BREAKS_ITS_LAW, Does, GOES_DEEP, LOOKING, LOST, Lost, MET, Machine, NOBODYS, NOWHERE,
    NUDGE_IS_LATE, NUDGES, RUNS_ON, Row, SHOWN_TWICE, STAYS, WAKES, meet_or_sleep, new_bell,
    record, ring_at, round_done, rounds, shared, soon, spin_until,
};
use carrick_arch::{Arch, PAGE};
use carrick_ladder::one_each::Cpu;
use carrick_mem::{Pool, Sys};
use carrick_sync::{Gate, ObjectL, Platform, Ticks, Until};
use core::{
    mem, ptr,
    sync::atomic::{
        AtomicU32,
        Ordering::{Acquire, Relaxed, Release},
    },
};

/// Whether `test` is one of these. Then it has passed.
pub fn row(row: &mut Row<'_, '_, '_>, test: &str) -> bool {
    match test {
        "the_idle_check_names_a_lost_wake" => row.the_idle_check_names_a_lost_wake(),
        "the_idle_check_counts_every_object" => row.the_idle_check_counts_every_object(),
        "the_idle_check_counts_no_object_twice" => row.the_idle_check_counts_no_object_twice(),
        "the_idle_check_asks_each_process" => row.the_idle_check_asks_each_process(),
        "the_idle_check_looks_at_the_memory" => row.the_idle_check_looks_at_the_memory(),
        "the_idle_check_measures_each_cpus_own_stack" => {
            row.the_idle_check_measures_each_cpus_own_stack()
        }
        "nobody_leaves_idle_during_the_check" => row.nobody_leaves_idle_during_the_check(),
        "a_late_nudge_waits_for_the_check" => row.a_late_nudge_waits_for_the_check(),
        _ => return false,
    }
    true
}

impl Row<'_, '_, '_> {
    /// Something comes, and nobody tells the one who waits for it.
    fn the_idle_check_names_a_lost_wake(&mut self) {
        let lost = Gate::new(Lost(AtomicU32::new(0)));
        let lost: &Gate<Lost, ObjectL, Machine> =
            Machine::memory().keep(self.at, lost).expect("room");
        LOST.store(ptr::from_ref(lost).cast_mut(), Release);
        let _other = self.launch(Does::TellsNobody);
        let end = lost.wait(self.at, self.me, (), Until::default());
        panic!("it had a wake after all: {end:?}")
    }
    /// An object waits for a time, and only we know of it.
    fn the_idle_check_counts_every_object(&mut self) {
        let hidden = Machine::memory().keep(self.at, Pool::new::<Machine>());
        let bell = new_bell(self.at, hidden.expect("room"), false);
        let later = Ticks(Cpu::now().0 + record().counter_hz);
        ring_at(self.at, &bell, Machine::clock(), later);
        self.wait_for_turn(NOBODYS)
    }
    /// The same, and it is shown twice.
    fn the_idle_check_counts_no_object_twice(&mut self) {
        SHOWN_TWICE.store(true, Relaxed);
        let bell = self.bell(false);
        let later = Ticks(Cpu::now().0 + record().counter_hz);
        ring_at(self.at, &bell, Machine::clock(), later);
        self.wait_for_turn(NOBODYS)
    }
    /// Nobody waits in vain, but a process finds something wrong with itself.
    fn the_idle_check_asks_each_process(&mut self) {
        BREAKS_ITS_LAW.store(true, Relaxed);
        let _asleep = self.launch(Does::Pass(NOBODYS, 1));
        self.wait_for_turn(NOBODYS)
    }
    /// Both CPUs sleep until the same moment, and the last of them looks at everything until long after that. The
    /// other one wakes meanwhile. It has to stay.
    fn nobody_leaves_idle_during_the_check(&mut self) {
        let other = self.launch(Does::SleepsAsLong(rounds()));
        let (mut ahead, mut met) = (soon(), 0);
        for round in 0..rounds() {
            meet_or_sleep(self.at, self.me);
            // Both are awake, and have this long to go to sleep. How long they need is up to the host: it may run
            // both CPUs on one of its own, in turns. So after a round in which one came too late they get twice
            // as long, and a bit less after each other one.
            let before = mem::replace(&mut met, MET.load(Relaxed));
            ahead = if round > 0 && met == before {
                ahead * 2
            } else {
                (ahead - ahead / 8).max(soon())
            };
            assert!(ahead < record().counter_hz, "one is too late each time");
            AHEAD.store(ahead, Relaxed);
            WAKES.store(Cpu::now().0 + ahead, Relaxed);
            meet_or_sleep(self.at, self.me);
            self.sleep_until(Ticks(WAKES.load(Relaxed)));
            assert!(!LOOKING.load(Acquire), "{STAYS}")
        }
        self.end_of(&other);
        let met = MET.load(Relaxed);
        shared().out[1].store(met.into(), Relaxed);
        assert!(met > rounds() / 2, "they met only {met} times");
    }
    /// Everybody who waits does so rightly, but some thread has nearly filled its stack.
    fn the_idle_check_looks_at_the_memory(&mut self) {
        let stacks = &Machine::memory().stacks;
        let stack = stacks.take(self.at).expect("a stack");
        // SAFETY: as deep as 12 KiB and one word. It is ours, and nobody runs on it.
        unsafe { stack.lowest().add(PAGE - 8).cast().write(7_u64) };
        stacks.give(&mut self.at.lend(), stack);
        self.wait_for_turn(NOBODYS)
    }
    /// The same for a CPU's own stack. An object that waits for a time hears of it there, while the CPU has nothing
    /// to do. The other CPU goes to sleep after that, so it's the one that looks.
    fn the_idle_check_measures_each_cpus_own_stack(&mut self) {
        GOES_DEEP.store(true, Relaxed);
        let _awake = self.launch(Does::OutlastsTheBell);
        spin_until(|| RUNS_ON.load(Acquire) != NOWHERE);
        let bell = self.bell(false);
        let soon = Ticks(Cpu::now().0 + record().counter_hz / 100);
        ring_at(self.at, &bell, Machine::clock(), soon);
        self.wait_for_turn(NOBODYS)
    }
    /// Somebody tells a thread something, and the interrupt is late: the thread has heard it by itself, and its CPU
    /// sleeps. So that CPU wakes, though nobody has taken it off the list of those that sleep. And just then
    /// another one looks at everything. The check itself sends the interrupt, so they meet each time.
    fn a_late_nudge_waits_for_the_check(&mut self) {
        for n in 1..=rounds() {
            while NUDGES.load(Relaxed) < n {
                NUDGE_IS_LATE.store(true, Relaxed);
                self.sleep_until(Ticks(Cpu::now().0 + soon()));
            }
            round_done();
        }
    }
}

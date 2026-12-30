//! Looks at a machine that runs, and keeps what it sees.
use crate::{KernelThread, Look, Looks, Lost, Running, Stack, State, Why};
use carrick_inspect::{AllThreads, BadImage, KernelImage, StackCopy, StackEnd, Threads, Waits};
use carrick_machine::{CpuId, CpuLook, Gpa, GuestRam, KernelVa, Registers, Seen, Sees, Ticks};
use carrick_wire::{BootRecord, CrashRecord, wrong};
use std::{
    mem::take,
    num::NonZeroU64,
    sync::{Arc, Mutex, MutexGuard, PoisonError, atomic::Ordering::Relaxed},
};

/// It copies a CPU's stack while that CPU stands still, and follows it later. So a CPU stands for as long as that copy takes, and until it has put
/// it away: all CPUs share one lock for that.
pub struct Looker {
    threads: Threads,
    ram: Arc<GuestRam>,
    record: BootRecord,
    counter_hz: NonZeroU64,
    kernel: carrick_inspect::KernelId,
    seen: Mutex<Seeing>,
}
#[derive(Default)]
struct Seeing {
    done: Vec<Look>,
    /// Nobody has followed these yet.
    stood: Vec<Stood>,
    lost: Vec<Lost>,
}
impl Seeing {
    /// Something should have been seen, and wasn't.
    fn misses(&mut self, asked: Ticks, why: Why) {
        if !wrong!(WhatIsMissedVanishes) {
            self.lost.push(Lost { asked, why })
        }
    }
    /// What one look at all threads has found, and what it missed.
    fn threads(&mut self, asked: Ticks, mut all: AllThreads) {
        if wrong!(WhoeverWasMetIsShown) {
            all.threads.off.append(&mut all.perhaps.off)
        }
        // Whoever was met after the list had changed may never have been a thread. `ListChanged` says that some are missing.
        let threads = all.threads;
        let looks = threads.off.into_iter().map(|off| Look {
            asked,
            cpu: None,
            thread: Some(off.thread),
            state: match off.waits {
                Waits::ForACpu => State::Ready,
                Waits::ForAWake => State::Sleeps,
            },
            stack: off.stack,
        });
        self.done.extend(looks);
        if !wrong!(WhoeverHasACpuVanishes) {
            let away = threads.away.into_iter().map(|thread| Look {
                thread: Some(thread),
                ..Look::new(asked, State::HasACpu, Stack::NONE)
            });
            self.done.extend(away)
        }
        if !wrong!(WhoeverMovedVanishes) {
            for thread in threads.moved {
                self.misses(asked, Why::Moved(thread))
            }
        }
        match Why::of_the_list(all.end) {
            Some(Why::ListChanged) if wrong!(AChangedListIsWhole) => {}
            Some(why) => self.misses(asked, why),
            None => {}
        }
    }
    /// All of it. `followed` makes a look of whoever only stood there.
    fn looks(self, mut looks: Looks, followed: impl Fn(&Stood) -> Look) -> Looks {
        let Seeing { done, stood, lost } = self;
        looks.seen = done;
        looks.seen.extend(stood.iter().map(followed));
        if !wrong!(WhatWasLostStaysBehind) {
            looks.lost = lost
        }
        looks
    }
}
struct Stood {
    asked: Ticks,
    cpu: CpuId,
    thread: Option<KernelThread>,
    registers: Registers,
    stack: StackCopy,
}
impl Stood {
    /// What it was doing. It has no `stack` if it waited for an interrupt.
    fn shown(&self, stack: Option<Stack>) -> Look {
        let Some(mut stack) = stack else {
            return Look {
                cpu: Some(self.cpu),
                ..Look::new(self.asked, State::Idle, Stack::NONE)
            };
        };
        if wrong!(ACpusStackIsAlwaysWhole) {
            stack.end = StackEnd::Whole
        }
        Look {
            cpu: Some(self.cpu),
            thread: self.thread,
            ..Look::new(self.asked, State::InTheKernel, stack)
        }
    }
}
/// Where a CPU stands in the kernel, or what it was doing if it wasn't there.
fn in_the_kernel(saw: Seen) -> Result<Registers, State> {
    match saw {
        Seen::Idle => Err(State::Idle),
        Seen::InAProgram if wrong!(AProgramIsIdle) => Err(State::Idle),
        Seen::InAProgram => Err(State::InAProgram),
        Seen::InTheKernel(registers) => Ok(*registers),
    }
}
impl Looker {
    /// `image` has to be the kernel that runs in `ram`. Any file with the same loaded bytes will do, and only one with all tables can follow a stack.
    pub fn new(
        image: &KernelImage<'_>,
        ram: Arc<GuestRam>,
        record: BootRecord,
    ) -> Result<Looker, BadImage> {
        image.is_in(&Running(&ram))?;
        let counter_hz = NonZeroU64::new(record.counter_hz);
        Ok(Looker {
            threads: Threads::of(image)?,
            ram,
            record,
            counter_hz: counter_hz.unwrap_or(NonZeroU64::MIN),
            kernel: image.id(),
            seen: Mutex::default(),
        })
    }
    fn seen(&self) -> MutexGuard<'_, Seeing> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// One look at each thread. Whoever has a CPU is only named. `asked` is the machine's time.
    pub fn at_threads(&self, asked: Ticks) {
        let free = Gpa(self.record.free_base);
        let all = self.threads.look(&Running(&self.ram), free);
        self.seen().threads(asked, all)
    }
    /// Whoever asks was held up, and notices it now: so many rounds were due meanwhile, and nobody was asked.
    ///
    /// Bare: a count of rounds.
    pub fn leaves_out(&self, now: Ticks, rounds: u64) {
        self.seen().misses(now, Why::LeftOut(rounds))
    }
    /// All that it has seen since the last time.
    pub fn taken(&self) -> Looks {
        let seeing = take(&mut *self.seen());
        let looks = Looks::new(self.kernel, self.counter_hz);
        seeing.looks(looks, |stood| self.followed(stood))
    }
    fn followed(&self, stood: &Stood) -> Look {
        let unwind = self.threads.unwind();
        // On a Mac nobody but the kernel's own code says that a CPU sleeps.
        let sleeps = unwind.waits_for_an_interrupt(stood.registers.pc);
        let follow = || unwind.follow(&stood.registers, &stood.stack);
        stood.shown((!sleeps).then(follow))
    }
    fn runs_on(&self, cpu: CpuId) -> Option<KernelThread> {
        runs_on(&self.ram, Gpa(self.record.crash), cpu)
    }
}
/// Which thread this CPU has. `records` has one for each. The kernel leaves the number there while the thread runs, and 0 while none does.
fn runs_on(ram: &GuestRam, records: Gpa, CpuId(cpu): CpuId) -> Option<KernelThread> {
    let size = size_of::<CrashRecord>() as u64;
    let cpu = u64::from(cpu).checked_add(u64::from(wrong!(TheNextCpusThreadIsNamed)))?;
    let at = Gpa(records.0.checked_add(cpu.checked_mul(size)?)?);
    let record = ram.bytes(at, size).ok()?;
    let thread = record.view::<CrashRecord>(0)?.thread.load(Relaxed);
    (thread != 0).then_some(KernelThread(thread))
}
impl Sees for Looker {
    fn saw(&self, look: CpuLook) {
        let CpuLook {
            cpu, asked, saw, ..
        } = look;
        let saw = match saw {
            Err(why) => {
                return self.seen().misses(asked, Why::Cpu(cpu, why));
            }
            Ok(saw) => in_the_kernel(saw),
        };
        let registers = match saw {
            Err(state) => {
                let runs = state == State::InAProgram;
                return self.seen().done.push(Look {
                    cpu: Some(cpu),
                    thread: runs.then(|| self.runs_on(cpu)).flatten(),
                    ..Look::new(asked, state, Stack::NONE)
                });
            }
            Ok(registers) => registers,
        };
        let sp = registers.get(self.threads.unwind().stack_pointer());
        let sp = KernelVa(sp.unwrap_or_default());
        let root = self.threads.root();
        // On its way in from a program, a CPU still has that one's stack.
        let stack = StackCopy::of(&Running(&self.ram), root, sp);
        let stack = stack.unwrap_or_else(|_| StackCopy::unread(sp));
        let thread = self.runs_on(cpu);
        self.seen().stood.push(Stood {
            asked,
            cpu,
            thread,
            registers,
            stack,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_inspect::{Cut, Found, KernelId, ListEnd, NoWay, OffCpu};
    use carrick_machine::{Missed, RAM_BASE};

    /// One look at all threads, for each way in which it can end. Two of them sleep or are ready, one has a CPU, and one moved. Three more were met in a
    /// list that had changed by then.
    #[test]
    fn a_look_at_all_threads_says_what_it_missed() {
        let off = |thread, waits| OffCpu {
            thread: KernelThread(thread),
            waits,
            turns: 1,
            stack: Stack::NONE,
        };
        let broken = NoWay::NotMapped;
        for (end, cut) in [
            (ListEnd::Whole, None),
            (ListEnd::Changed, Some(Why::ListChanged)),
            (ListEnd::TooMany, Some(Why::TooManyThreads)),
            (
                ListEnd::Unreadable(broken),
                Some(Why::ListUnreadable(broken)),
            ),
            (ListEnd::NoList, Some(Why::NoList)),
        ] {
            let all = AllThreads {
                threads: Found {
                    off: vec![off(7, Waits::ForAWake), off(8, Waits::ForACpu)],
                    away: vec![KernelThread(5)],
                    moved: vec![KernelThread(9)],
                },
                perhaps: Found {
                    off: vec![off(0x1234, Waits::ForAWake)],
                    away: vec![KernelThread(0x1235)],
                    moved: vec![KernelThread(0x1236)],
                },
                end,
            };
            let mut seen = Seeing::default();
            seen.threads(Ticks(5), all);
            let states = seen.done.iter().map(|look| (look.thread, look.state));
            let states: Vec<_> = states.collect();
            let wanted = [(7, State::Sleeps), (8, State::Ready), (5, State::HasACpu)];
            let wanted = wanted.map(|(thread, state)| (Some(KernelThread(thread)), state));
            assert_eq!(states, wanted, "who was seen");
            let lost: Vec<_> = seen.lost.into_iter().map(|lost| lost.why).collect();
            let moved = Some(Why::Moved(KernelThread(9)));
            let wanted: Vec<_> = moved.into_iter().chain(cut).collect();
            assert_eq!(lost, wanted, "the list ended so: {end:?}");
        }
    }

    #[test]
    fn whatever_is_missed_is_said() {
        let mut seen = Seeing::default();
        let all = [
            Why::Cpu(CpuId(1), Missed::Late),
            Why::LeftOut(3),
            Why::Moved(KernelThread(7)),
            Why::ListChanged,
        ];
        let asked = Ticks(5);
        for why in all.clone() {
            seen.misses(asked, why)
        }
        let wanted = all.map(|why| Lost { asked, why });
        assert_eq!(seen.lost, wanted, "what was missed");
    }
    /// A CPU was in the kernel, and nobody could follow its stack to the beginning. Whoever hides that shows callers as all there are.
    #[test]
    fn a_cut_stack_of_a_cpu_stays_cut() {
        let stood = Stood {
            asked: Ticks(5),
            cpu: CpuId(1),
            thread: Some(KernelThread(7)),
            registers: Registers::at(KernelVa(0)),
            stack: StackCopy::unread(KernelVa(0)),
        };
        for end in [StackEnd::Whole, StackEnd::Cut(Cut::NoTable)] {
            let look = stood.shown(Some(Stack { calls: vec![], end }));
            assert_eq!(look.stack.end, end, "how its stack ended");
            let whose = (look.cpu, look.thread, look.state);
            let wanted = (stood.cpu, stood.thread, State::InTheKernel);
            assert_eq!(whose, (Some(wanted.0), wanted.1, wanted.2));
        }
        let sleeps = stood.shown(None);
        assert_eq!((sleeps.state, sleeps.thread), (State::Idle, None));
    }
    #[test]
    fn a_cpu_that_runs_a_program_isnt_idle() {
        let kernel = Seen::InTheKernel(Box::new(Registers::at(KernelVa(0))));
        let states = [Seen::Idle, Seen::InAProgram, kernel].map(|saw| in_the_kernel(saw).err());
        let wanted = [Some(State::Idle), Some(State::InAProgram), None];
        assert_eq!(states, wanted, "what a CPU was doing");
    }
    /// Whoever takes the looks gets those that were ready, those whose stack nobody had followed yet, and what was missed.
    #[test]
    fn whoever_takes_the_looks_gets_what_was_missed_too() {
        let look = |cpu| Look {
            asked: Ticks(5),
            cpu: Some(CpuId(cpu)),
            thread: None,
            state: State::Idle,
            stack: Stack::NONE,
        };
        let mut seen = Seeing::default();
        seen.done.push(look(0));
        seen.stood.push(Stood {
            asked: Ticks(5),
            cpu: CpuId(1),
            thread: None,
            registers: Registers::at(KernelVa(0)),
            stack: StackCopy::unread(KernelVa(0)),
        });
        seen.misses(Ticks(5), Why::ListChanged);
        let looks = Looks::new(KernelId([0; 32]), NonZeroU64::MIN);
        let looks = seen.looks(looks, |stood| look(stood.cpu.0));
        assert_eq!(looks.seen, [look(0), look(1)]);
        let lost = Lost {
            asked: Ticks(5),
            why: Why::ListChanged,
        };
        assert_eq!(looks.lost, [lost], "one was missed");
    }
    #[test]
    fn each_cpu_has_its_own_thread() {
        let ram = GuestRam::new(RAM_BASE, 2 << 20).expect("some RAM");
        let size = size_of::<CrashRecord>() as u64;
        for (cpu, thread) in [7, 0, 9].into_iter().enumerate() {
            let at = Gpa(RAM_BASE.0 + cpu as u64 * size);
            let record = ram.bytes(at, size).expect("a record");
            let record = record.view::<CrashRecord>(0).expect("a whole one");
            record.thread.store(thread, Relaxed);
        }
        let runs = [0, 1, 2].map(|cpu| runs_on(&ram, RAM_BASE, CpuId(cpu)));
        let wanted = [Some(KernelThread(7)), None, Some(KernelThread(9))];
        assert_eq!(runs, wanted, "who runs where");
    }
}

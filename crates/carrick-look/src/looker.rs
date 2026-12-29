//! Looks at a machine that runs, and keeps what it sees.
use crate::{KernelThread, Look, Looks, Lost, Running, Stack, State, Why};
use carrick_inspect::{BadImage, KernelImage, ListEnd, StackCopy, Threads, Waits};
use carrick_machine::{CpuId, CpuLook, Gpa, GuestRam, KernelVa, Registers, Seen, Sees, Ticks};
use carrick_wire::{BootRecord, CrashRecord};
use std::{
    mem::take,
    num::NonZeroU64,
    sync::{Arc, Mutex, MutexGuard, PoisonError, atomic::Ordering::Relaxed},
};

/// It copies a CPU's stack while that CPU stands still, and follows it later. So a CPU stands as long as that copy takes, and no longer.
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
struct Stood {
    asked: Ticks,
    cpu: CpuId,
    thread: Option<KernelThread>,
    registers: Registers,
    stack: StackCopy,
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
    /// One look at each thread that is on no CPU. `asked` is the machine's time.
    pub fn at_threads(&self, asked: Ticks) {
        let free = Gpa(self.record.free_base);
        let all = self.threads.look(&Running(&self.ram), free);
        let looks = all.off.into_iter().map(|off| Look {
            asked,
            cpu: None,
            thread: Some(off.thread),
            state: match off.waits {
                Waits::ForACpu => State::Ready,
                Waits::ForAWake => State::Sleeps,
            },
            stack: off.stack,
        });
        let mut seen = self.seen();
        seen.done.extend(looks);
        let moved = all.moved.into_iter().map(Why::Moved);
        let cut = match all.end {
            ListEnd::Whole => None,
            ListEnd::Changed | ListEnd::Unreadable(_) => Some(Why::ListChanged),
            ListEnd::TooMany => Some(Why::TooManyThreads),
        };
        let lost = moved.chain(cut).map(|why| Lost { asked, why });
        seen.lost.extend(lost)
    }
    /// Whoever asks was held up, and notices it now: so many rounds were due meanwhile, and nobody was asked.
    ///
    /// Bare: a count of rounds.
    pub fn leaves_out(&self, now: Ticks, rounds: u64) {
        let why = Why::LeftOut(rounds);
        self.seen().lost.push(Lost { asked: now, why })
    }
    /// All that it has seen since the last time.
    pub fn taken(&self) -> Looks {
        let Seeing { done, stood, lost } = take(&mut *self.seen());
        let mut seen = done;
        seen.extend(stood.into_iter().map(|stood| self.followed(&stood)));
        let mut looks = Looks::new(self.kernel, self.counter_hz);
        (looks.seen, looks.lost) = (seen, lost);
        looks
    }
    fn followed(&self, stood: &Stood) -> Look {
        let Stood { asked, cpu, .. } = *stood;
        let unwind = self.threads.unwind();
        let at = stood.registers.pc;
        // On a Mac nobody but the kernel's own code says that a CPU sleeps.
        if unwind.waits_for_an_interrupt(at) {
            return Look {
                asked,
                cpu: Some(cpu),
                thread: None,
                state: State::Idle,
                stack: Stack::NONE,
            };
        }
        let stack = unwind.follow(&stood.registers, &stood.stack);
        Look {
            asked,
            cpu: Some(cpu),
            thread: stood.thread,
            state: State::InTheKernel,
            stack,
        }
    }
    /// The kernel leaves the number there while the thread runs, and 0 while none does.
    fn runs_on(&self, CpuId(cpu): CpuId) -> Option<KernelThread> {
        let size = size_of::<CrashRecord>() as u64;
        let skip = u64::from(cpu).checked_mul(size)?;
        let at = Gpa(self.record.crash.checked_add(skip)?);
        let record = self.ram.bytes(at, size).ok()?;
        let thread = record.view::<CrashRecord>(0)?.thread.load(Relaxed);
        (thread != 0).then_some(KernelThread(thread))
    }
}
impl Sees for Looker {
    fn saw(&self, look: CpuLook) {
        let CpuLook {
            cpu, asked, saw, ..
        } = look;
        let registers = match saw {
            Err(why) => {
                let why = Why::Cpu(cpu, why);
                return self.seen().lost.push(Lost { asked, why });
            }
            Ok(state @ (Seen::Idle | Seen::InAProgram)) => {
                let (state, thread) = if state == Seen::Idle {
                    (State::Idle, None)
                } else {
                    (State::InAProgram, self.runs_on(cpu))
                };
                return self.seen().done.push(Look {
                    asked,
                    cpu: Some(cpu),
                    thread,
                    state,
                    stack: Stack::NONE,
                });
            }
            Ok(Seen::InTheKernel(registers)) => *registers,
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

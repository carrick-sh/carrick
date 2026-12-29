//! Looks at a machine that runs, and keeps what it sees.
use crate::{Look, Looks, Lost, Running, Stack, State, Why};
use carrick_inspect::{AllThreads, BadImage, KernelImage, Threads, Waits};
use carrick_machine::{Gpa, GuestRam, Ticks};
use carrick_wire::{BootRecord, wrong};
use std::{
    mem::take,
    num::NonZeroU64,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

/// The machine runs on while it looks. A thread that got a CPU meanwhile is lost, and it says so.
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
    lost: Vec<Lost>,
}
impl Seeing {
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
        let moved = threads.moved.into_iter().map(Why::Moved);
        let lost = moved.chain(Why::of_the_list(all.end));
        self.lost.extend(lost.map(|why| Lost { asked, why }))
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
    /// All that it has seen since the last time.
    pub fn taken(&self) -> Looks {
        let Seeing { done, lost } = take(&mut *self.seen());
        let mut looks = Looks::new(self.kernel, self.counter_hz);
        (looks.seen, looks.lost) = (done, lost);
        looks
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KernelThread;
    use carrick_inspect::{Found, ListEnd, NoWay, OffCpu};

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
}

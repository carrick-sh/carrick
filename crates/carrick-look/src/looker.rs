//! Looks at a machine that runs, and keeps what it sees.
use crate::{Look, Looks, Lost, Running, Stack, State, Why};
use carrick_inspect::{BadImage, KernelImage, ListEnd, Threads, Waits};
use carrick_machine::{Gpa, GuestRam, Ticks};
use carrick_wire::BootRecord;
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
        let away = threads.away.into_iter().map(|thread| Look {
            thread: Some(thread),
            ..Look::new(asked, State::HasACpu, Stack::NONE)
        });
        let mut seen = self.seen();
        seen.done.extend(looks.chain(away));
        let moved = threads.moved.into_iter().map(Why::Moved);
        let lost = moved
            .chain(Why::of_the_list(all.end))
            .map(|why| Lost { asked, why });
        seen.lost.extend(lost)
    }
    /// All that it has seen since the last time.
    pub fn taken(&self) -> Looks {
        let Seeing { done, lost } = take(&mut *self.seen());
        let mut looks = Looks::new(self.kernel, self.counter_hz);
        (looks.seen, looks.lost) = (done, lost);
        looks
    }
}

//! All threads of a kernel that are on no CPU, each with its stack.
use crate::{
    BadImage, KernelImage, KernelVa, Memory, NoWay, Paging, Root, Stack, StackCopy, Unwind, read,
};
use carrick_machine::{Gpa, Registers};
use carrick_wire::{ThreadMap, received, wrong};
use std::sync::atomic::{Ordering::SeqCst, fence};

/// More threads than any machine of ours has had. Whoever goes along a damaged list stops here.
const MOST_THREADS: usize = 1 << 16;

/// The kernel's own number for a thread, as its crash report and its trace have it. No program ever sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelThread(pub u64);
/// Where a kernel's threads are, and how to follow their stacks.
pub struct Threads {
    unwind: Unwind,
    map: ThreadMap,
    root: Root,
    /// Where every thread stands that has no CPU.
    switched: KernelVa,
}
/// What one look has found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllThreads {
    /// Those that are on no CPU, the oldest first.
    pub off: Vec<OffCpu>,
    /// Those that had a CPU, or haven't been started. Their stacks say nothing.
    pub away: Vec<KernelThread>,
    /// Those that changed while somebody read them.
    pub moved: Vec<KernelThread>,
    /// Whether that is all.
    pub end: ListEnd,
}
/// A thread that has no CPU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OffCpu {
    /// Which one.
    pub thread: KernelThread,
    /// What it waits for.
    pub waits: Waits,
    /// How many turns on a CPU it has had. If that is the same in two looks, it has slept from one to the other.
    ///
    /// Bare: a count.
    pub turns: u64,
    /// Where it left.
    pub stack: Stack,
}
/// What a thread without a CPU waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Waits {
    /// Only for a CPU.
    ForACpu,
    /// For somebody to wake it.
    ForAWake,
}
/// How the way along the list of threads ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ListEnd {
    /// At its end.
    Whole,
    /// It changed. Whoever comes behind that place wasn't seen.
    Changed,
    /// There were more than anybody goes to.
    TooMany,
    /// Something in it can't be read.
    Unreadable(NoWay),
}
/// One thread at one moment.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Seen {
    turns: u64,
    id: KernelThread,
    saved: KernelVa,
    state: u64,
}
impl Threads {
    /// From the kernel's own file.
    pub fn of(image: &KernelImage<'_>) -> Result<Threads, BadImage> {
        let table = image.symbol("kernel_root")?;
        let table = image
            .physical(table)
            .ok_or(BadImage::NoSymbol("kernel_root"))?;
        let paging = Paging::for_the_kernel(image.machine());
        let paging = paging.ok_or(BadImage::NoTables)?;
        Ok(Threads {
            unwind: Unwind::of(image)?,
            map: image.thread_map()?,
            root: Root { paging, table },
            switched: image.symbol("switched")?,
        })
    }
    /// The kernel's own address space.
    pub fn root(&self) -> Root {
        self.root
    }
    /// How to follow a stack.
    pub fn unwind(&self) -> &Unwind {
        &self.unwind
    }
    /// Looks at each thread once. Nobody in the machine waits for that, so some may go on meanwhile. What such a one has on its stack is thrown
    /// away, and [`AllThreads::moved`] has it.
    ///
    /// `free` is [`BootRecord::free_base`](carrick_wire::BootRecord::free_base). A kernel that has only just started has no list yet. Then the
    /// address behind it is 0, and leads nowhere.
    pub fn look(&self, memory: &(impl Memory + ?Sized), free: Gpa) -> AllThreads {
        let mut all = AllThreads {
            off: Vec::new(),
            away: Vec::new(),
            moved: Vec::new(),
            end: ListEnd::Whole,
        };
        // The way along the list first and quickly: a thread that begins or ends in the middle of it cuts it off.
        let mut threads = Vec::new();
        all.end = match self.each(memory, free, &mut threads) {
            Ok(end) => end,
            Err(why) => ListEnd::Unreadable(why),
        };
        for (links, id) in threads {
            let Ok(before) = self.seen(memory, links) else {
                all.moved.push(id);
                continue;
            };
            if before.id != id {
                all.moved.push(id);
                continue;
            }
            if before.state == self.map.away {
                all.away.push(id);
                continue;
            }
            let copy = StackCopy::of(memory, self.root, before.saved);
            // What the stack says is older than what comes now.
            fence(SeqCst);
            let after = self.seen(memory, links);
            let (Ok(copy), true) = (copy, after == Ok(before) || wrong!(AThreadThatRanCounts))
            else {
                all.moved.push(id);
                continue;
            };
            let mut registers = Registers::at(self.switched);
            registers.set(self.unwind.stack_pointer(), before.saved.0);
            let stack = self.unwind.follow(&registers, &copy);
            let waits = if before.state == self.map.queued {
                Waits::ForACpu
            } else {
                Waits::ForAWake
            };
            let thread = id;
            all.off.push(OffCpu {
                thread,
                waits,
                turns: before.turns,
                stack,
            })
        }
        all
    }
    fn each(
        &self,
        memory: &(impl Memory + ?Sized),
        free: Gpa,
        into: &mut Vec<(KernelVa, KernelThread)>,
    ) -> Result<ListEnd, NoWay> {
        let kernel = free.0.checked_add(self.map.kernel).map(Gpa);
        let kernel = kernel.ok_or(NoWay::NoAddress)?;
        let kernel = received(|to| memory.read(kernel, to)).map_err(NoWay::Memory)?;
        let threads = self.word(memory, KernelVa(kernel), self.map.threads)?;
        let ends = self.word(memory, KernelVa(threads), self.map.list)?;
        let mut last = KernelVa(ends);
        loop {
            let next = KernelVa(self.word(memory, last, self.map.after)?);
            if next.0 == 0 {
                return Ok(ListEnd::Whole);
            }
            if into.len() >= MOST_THREADS {
                return Ok(ListEnd::TooMany);
            }
            // Whoever is no more in the list may still say who came next.
            let before = self.word(memory, next, self.map.before)?;
            let of_the_first = into.is_empty() && before == 0;
            if before != last.0 && !of_the_first {
                return Ok(ListEnd::Changed);
            }
            let id = self.word(memory, next, self.map.id)?;
            into.push((next, KernelThread(id)));
            last = next;
        }
    }
    /// The turns come first here and last in the kernel. So if they are the same later, no turn has begun in between, and if the state said that
    /// it was off its CPU, then it still is: see [`ThreadMap::turns`].
    fn seen(&self, memory: &(impl Memory + ?Sized), links: KernelVa) -> Result<Seen, NoWay> {
        let map = &self.map;
        let turns = self.word(memory, links, map.turns)?;
        fence(SeqCst);
        let state = self.root.at(links).plus(map.state);
        let state: u8 = read(memory, state.ok_or(NoWay::NoAddress)?)?;
        Ok(Seen {
            turns,
            id: KernelThread(self.word(memory, links, map.id)?),
            saved: KernelVa(self.word(memory, links, map.saved)?),
            state: state.into(),
        })
    }
    fn word(
        &self,
        memory: &(impl Memory + ?Sized),
        from: KernelVa,
        skip: u64,
    ) -> Result<u64, NoWay> {
        let at = self.root.at(from).plus(skip);
        read(memory, at.ok_or(NoWay::NoAddress)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cut, NotRead, StackEnd};
    use carrick_wire::{Racy, bytes_of};
    use std::cell::RefCell;

    const PAGE: u64 = 0x5000;
    /// Where the kernel has that page.
    const KERNEL: u64 = 0xffff_8000_0000_0000;
    const ENDS: u64 = 0xc0;
    const LINKS: u64 = 0x100;
    const STACK: u64 = 0xe00;
    const MAP: ThreadMap = ThreadMap {
        kernel: 0,
        threads: 8,
        list: 16,
        after: 0,
        before: 8,
        id: 16,
        saved: 24,
        turns: 32,
        state: 40,
        away: 0,
        queued: 2,
    };
    /// One page with one thread in it, behind four tables. Whoever reads the thread's stack finds it as it was, and right after that the thread
    /// may get a CPU.
    struct OneThread {
        bytes: RefCell<Vec<u8>>,
        gets_a_cpu: bool,
    }
    impl OneThread {
        fn new(gets_a_cpu: bool) -> OneThread {
            let it = OneThread {
                bytes: vec![0; 0x6000].into(),
                gets_a_cpu,
            };
            for (table, next) in [(0x1000 + 256 * 8, 0x2000), (0x2000, 0x3000)] {
                it.put(table, next | 0b11)
            }
            for (table, next) in [(0x3000, 0x4000), (0x4000, PAGE)] {
                it.put(table, next | 0b11)
            }
            let (kernel, pool) = (0x40, 0x80);
            it.put(PAGE + MAP.kernel, KERNEL + kernel);
            it.put(PAGE + kernel + MAP.threads, KERNEL + pool);
            it.put(PAGE + pool + MAP.list, KERNEL + ENDS);
            it.put(PAGE + ENDS + MAP.after, KERNEL + LINKS);
            it.put(PAGE + LINKS + MAP.before, KERNEL + ENDS);
            it.put(PAGE + LINKS + MAP.id, 7);
            it.put(PAGE + LINKS + MAP.saved, KERNEL + STACK);
            it.put(PAGE + LINKS + MAP.turns, 1);
            it.put(PAGE + LINKS + MAP.state, 1);
            it
        }
        fn put(&self, at: u64, word: u64) {
            let mut bytes = self.bytes.borrow_mut();
            let to = bytes.iter_mut().skip(at as usize);
            to.zip(bytes_of(&word)).for_each(|(to, from)| *to = *from)
        }
    }
    impl Memory for OneThread {
        fn read(&self, Gpa(at): Gpa, into: &Racy<'_>) -> Result<(), NotRead> {
            let bytes = self.bytes.borrow().get(at as usize..).map(<[u8]>::to_vec);
            let bytes = bytes.ok_or(NotRead::NoMemory)?;
            let bytes = bytes.get(..into.len()).ok_or(NotRead::NoMemory)?;
            into.copy_from(bytes);
            if at == PAGE + STACK && self.gets_a_cpu {
                self.put(PAGE + LINKS + MAP.turns, 2)
            }
            Ok(())
        }
    }
    fn look(memory: &OneThread) -> AllThreads {
        let threads = Threads {
            unwind: Unwind::without_tables(),
            map: MAP,
            root: Root {
                paging: Paging::X86,
                table: Gpa(0x1000),
            },
            switched: KernelVa(KERNEL),
        };
        threads.look(memory, Gpa(PAGE))
    }

    #[test]
    fn a_stack_counts_only_if_nobody_was_on_it() {
        let still = look(&OneThread::new(false));
        let stack = Stack {
            calls: vec![crate::Call::At(KernelVa(KERNEL))],
            end: StackEnd::Cut(Cut::NoTable),
        };
        let sleeper = OffCpu {
            thread: KernelThread(7),
            waits: Waits::ForAWake,
            turns: 1,
            stack,
        };
        assert_eq!((still.off, still.end), (vec![sleeper], ListEnd::Whole));

        let ran = look(&OneThread::new(true));
        assert_eq!(ran.off, [], "a stack that somebody was on");
        assert_eq!(ran.moved, [KernelThread(7)]);
    }
    /// Whoever is behind a link that leads elsewhere wasn't seen, and that is said.
    #[test]
    fn a_list_that_changes_is_never_whole() {
        let memory = OneThread::new(false);
        memory.put(PAGE + LINKS + MAP.after, KERNEL + ENDS);
        let all = look(&memory);
        assert_eq!((all.off.len(), all.end), (1, ListEnd::Changed));
        memory.put(PAGE + LINKS + MAP.after, KERNEL + 0x1000);
        assert!(matches!(look(&memory).end, ListEnd::Unreadable(_)));
    }
}

//! All threads of a kernel that are on no CPU, each with its stack.
use crate::{
    BadImage, KernelImage, KernelVa, Memory, NoWay, Paging, Root, Stack, StackCopy, Unwind, read,
};
use carrick_machine::{Gpa, Registers};
use carrick_wire::{Along, ThreadMap, Words, received, wrong};
use std::{
    num::NonZeroU64,
    sync::atomic::{Ordering::SeqCst, fence},
};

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
    /// For somebody to wake it. A thread that gives its CPU away looks like that too, for the moment between its last instruction and the queue.
    ForAWake,
}
/// How the way along the list of threads ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ListEnd {
    /// At its end, and the list says that it hasn't changed since the first look.
    Whole,
    /// A thread has begun or ended meanwhile, or was just about to: any one, however far from those that were met. Others may be missing.
    /// Wherever the way broke off then, this is the answer.
    Changed,
    /// There were more than anybody goes to, in a list that stood still.
    TooMany,
    /// Something in it can't be read, and it stood still.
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
        // The way along the list first and quickly: a thread that begins or ends in the middle of it may cut it off.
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
            if before.id != id && !wrong!(WhoeverIsThereNowWillDo) {
                all.moved.push(id);
                continue;
            }
            if before.state == self.map.away && !wrong!(ARunningThreadHasAStack) {
                all.away.push(id);
                continue;
            }
            let copy = StackCopy::of(memory, self.root, before.saved);
            // What the stack says is older than what comes now.
            fence(SeqCst);
            let after = self.seen(memory, links);
            let after = if wrong!(OnlyTheTurnsCount) {
                let turns = |Seen { turns, .. }| Seen { turns, ..before };
                after.map(turns)
            } else {
                after
            };
            let still = after == Ok(before) || wrong!(AThreadThatRanCounts);
            let (Ok(copy), true) = (copy, still) else {
                all.moved.push(id);
                continue;
            };
            let mut registers = Registers::at(self.switched);
            registers.set(self.unwind.stack_pointer(), before.saved.0);
            let stack = self.unwind.follow(&registers, &copy);
            let waits = if before.state == self.map.queued && !wrong!(EverybodySleeps) {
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
        let list = KernelVa(self.word(memory, KernelVa(threads), self.map.list)?);
        let kernel = Outside(self.root, memory);
        let way = self.map.along(&kernel, list, |links, id| {
            into.push((links, KernelThread(id)))
        })?;
        Ok(match way {
            Along::Whole => ListEnd::Whole,
            Along::Changed => ListEnd::Changed,
            Along::TooMany => ListEnd::TooMany,
        })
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
        Outside(self.root, memory).word(from, skip)
    }
}
/// A kernel's words, read through its own tables.
struct Outside<'a, M: ?Sized>(Root, &'a M);
impl<M: Memory + ?Sized> Words for Outside<'_, M> {
    type Place = KernelVa;
    type NoWay = NoWay;
    fn word(&self, from: KernelVa, skip: u64) -> Result<u64, NoWay> {
        let Outside(root, memory) = self;
        let at = root.at(from).plus(skip);
        read(*memory, at.ok_or(NoWay::NoAddress)?)
    }
    fn place(pointer: NonZeroU64) -> KernelVa {
        KernelVa(pointer.get())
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
    const TURNS: u64 = PAGE + LINKS + MAP.turns;
    const MAP: ThreadMap = ThreadMap {
        kernel: 0,
        threads: 8,
        list: 16,
        after: 0,
        changes: 8,
        id: 16,
        saved: 24,
        turns: 32,
        state: 40,
        away: 0,
        queued: 2,
    };
    /// Where a second thread is, if there is one.
    const SECOND: u64 = 0x200;
    const THIRD: u64 = 0x280;
    /// What the kernel does right after somebody has read a word: it writes these.
    type Then = (u64, Vec<(u64, u64)>);
    /// One page with one thread in it, behind four tables.
    struct OneThread {
        bytes: RefCell<Vec<u8>>,
        then: RefCell<Option<Then>>,
    }
    impl OneThread {
        fn still() -> OneThread {
            let it = OneThread {
                bytes: vec![0; 0x6000].into(),
                then: None.into(),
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
            it.put(PAGE + LINKS + MAP.id, 7);
            it.put(PAGE + LINKS + MAP.saved, KERNEL + STACK);
            it.put(PAGE + LINKS + MAP.turns, 1);
            it.put(PAGE + LINKS + MAP.state, 1);
            it
        }
        /// Whoever reads the word at `at` finds it as it was. Right after that, once, the kernel writes these.
        fn then(at: u64, writes: &[(u64, u64)]) -> OneThread {
            let it = OneThread::still();
            it.changes(at, writes);
            it
        }
        fn changes(&self, at: u64, writes: &[(u64, u64)]) {
            *self.then.borrow_mut() = Some((at, writes.to_vec()))
        }
        /// Adds a second one, with the number 8.
        fn and_a_second(self) -> OneThread {
            self.put(PAGE + LINKS + MAP.after, KERNEL + SECOND);
            self.put(PAGE + SECOND + MAP.id, 8);
            self
        }
        fn put(&self, at: u64, word: u64) {
            let mut bytes = self.bytes.borrow_mut();
            let to = bytes.iter_mut().skip(at as usize);
            to.zip(bytes_of(&word)).for_each(|(to, from)| *to = *from)
        }
    }
    impl Memory for OneThread {
        fn read(&self, Gpa(at): Gpa, into: &Racy<'_>) -> Result<(), NotRead> {
            let bytes = self.bytes.borrow();
            let there = bytes.get(at as usize..).and_then(|b| b.get(..into.len()));
            into.copy_from(there.ok_or(NotRead::NoMemory)?);
            drop(bytes);
            let now = self.then.borrow_mut().take_if(|(when, _)| *when == at);
            for (at, word) in now.map(|(_, writes)| writes).unwrap_or_default() {
                self.put(at, word)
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
        let still = look(&OneThread::still());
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

        let ran = look(&OneThread::then(PAGE + STACK, &[(TURNS, 2)]));
        assert_eq!(ran.off, [], "a stack that somebody was on");
        assert_eq!(ran.moved, [KernelThread(7)]);
        // The turns are the same in each of these, and something else isn't.
        for (what, now) in [(MAP.id, 9), (MAP.saved, KERNEL + STACK + 8), (MAP.state, 2)] {
            let other = [(PAGE + LINKS + what, now)];
            let ran = look(&OneThread::then(PAGE + STACK, &other));
            assert_eq!(ran.off, [], "only the turns were compared");
        }
    }
    /// Between the list and the thread itself another one has come to the same place.
    #[test]
    fn a_place_belongs_to_one_thread() {
        let other = look(&OneThread::then(TURNS, &[(PAGE + LINKS + MAP.id, 9)]));
        assert_eq!(other.off, [], "somebody else's stack");
        assert_eq!(other.moved, [KernelThread(7)]);
    }
    #[test]
    fn each_state_has_its_own_word() {
        let memory = OneThread::still();
        memory.put(PAGE + LINKS + MAP.state, MAP.queued);
        let waits = look(&memory).off.first().map(|thread| thread.waits);
        assert_eq!(waits, Some(Waits::ForACpu), "it is ready");
        memory.put(PAGE + LINKS + MAP.state, MAP.away);
        let all = look(&memory);
        assert_eq!(all.off, [], "a stack that is in use");
        assert_eq!(all.away, [KernelThread(7)]);
    }
    const CHANGES: u64 = PAGE + ENDS + MAP.changes;
    /// The first one of the list ends while somebody stands on it. It has nobody behind it any more, and the second one is still there.
    const THE_FIRST_LEAVES: [(u64, u64); 4] = [
        (CHANGES, 1),
        (PAGE + LINKS + MAP.after, 0),
        (PAGE + ENDS + MAP.after, KERNEL + SECOND),
        (CHANGES, 2),
    ];
    #[test]
    fn a_thread_that_ends_is_not_the_lists_end() {
        let all = look(&OneThread::still().and_a_second());
        assert_eq!((all.off.len(), all.away.len()), (1, 1));
        assert_eq!(all.end, ListEnd::Whole);

        let memory = OneThread::still().and_a_second();
        memory.changes(PAGE + LINKS + MAP.id, &THE_FIRST_LEAVES);
        let end = look(&memory).end;
        assert_eq!(end, ListEnd::Changed, "the second one is missing");
    }
    /// A thread ends, and a new one gets its place at once and is the last of the list. Whoever stood there doesn't notice: the place is a
    /// thread's as before, and leads to the list's end.
    #[test]
    fn another_thread_gets_the_place() {
        let first = [
            (PAGE + LINKS + MAP.id, 9),
            (CHANGES, 3),
            (PAGE + SECOND + MAP.after, KERNEL + LINKS),
            (CHANGES, 4),
        ];
        let memory = OneThread::still().and_a_second();
        // Right after the way to the first one was read, so its number comes next.
        memory.changes(
            PAGE + ENDS + MAP.after,
            &[&THE_FIRST_LEAVES[..], &first].concat(),
        );
        let all = look(&memory);
        assert_eq!(
            numbers(&all),
            [9],
            "the new one is met, and nobody behind it"
        );
        assert_eq!(all.end, ListEnd::Changed, "8 was there all the time");

        let memory = OneThread::still().and_a_second();
        memory.put(PAGE + SECOND + MAP.after, KERNEL + THIRD);
        memory.put(PAGE + THIRD + MAP.id, 5);
        let in_the_middle = [
            (CHANGES, 1),
            (PAGE + SECOND + MAP.after, 0),
            (PAGE + LINKS + MAP.after, KERNEL + THIRD),
            (CHANGES, 2),
            (PAGE + SECOND + MAP.id, 9),
            (CHANGES, 3),
            (PAGE + THIRD + MAP.after, KERNEL + SECOND),
            (CHANGES, 4),
        ];
        memory.changes(PAGE + LINKS + MAP.after, &in_the_middle);
        let all = look(&memory);
        assert_eq!(
            numbers(&all),
            [7, 9],
            "the new one is met, and nobody behind it"
        );
        assert_eq!(all.end, ListEnd::Changed, "5 was there all the time");
    }
    /// The numbers of all that were met.
    fn numbers(all: &AllThreads) -> Vec<u64> {
        let off = all.off.iter().map(|off| off.thread);
        let all = off
            .chain(all.away.iter().copied())
            .chain(all.moved.iter().copied());
        all.map(|KernelThread(id)| id).collect()
    }
    /// As in a dump that somebody has taken just then. Whoever is there is shown all the same.
    #[test]
    fn a_change_that_is_under_way() {
        let memory = OneThread::still();
        memory.put(CHANGES, 1);
        let all = look(&memory);
        assert_eq!(numbers(&all), [7]);
        assert_eq!(all.end, ListEnd::Changed, "somebody is in the middle of it");
    }
    /// Both ways to break off, each in a list that stood still and in one that has changed meanwhile. The place that was given back may hold
    /// anything, so what somebody meets there says nothing of the list.
    #[test]
    fn a_change_wins_over_whatever_was_met() {
        let broken = |leads_to| {
            let memory = OneThread::still();
            memory.put(PAGE + LINKS + MAP.after, leads_to);
            memory.put(PAGE + LINKS + MAP.state, MAP.away);
            let stood_still = look(&memory);
            memory.changes(PAGE + LINKS + MAP.after, &[(CHANGES, 2)]);
            let changed = look(&memory).end;
            assert_eq!(changed, ListEnd::Changed, "it has only changed");
            stood_still
        };
        let nowhere = broken(KERNEL + 0x1000);
        assert_eq!(numbers(&nowhere), [7]);
        assert!(matches!(nowhere.end, ListEnd::Unreadable(_)));
        // A circle, so nobody ever comes to its end.
        let circle = broken(KERNEL + LINKS);
        assert_eq!(circle.away.len(), <Outside<'_, OneThread> as Words>::MOST);
        assert_eq!(circle.end, ListEnd::TooMany);
    }
    #[test]
    fn a_copy_has_no_room_to_spare() {
        let root = Root {
            paging: Paging::X86,
            table: Gpa(0x1000),
        };
        let copy = StackCopy::of(&OneThread::still(), root, KernelVa(KERNEL + STACK));
        let (len, room) = copy.map(|copy| copy.size()).expect("a stack");
        assert_eq!(len, 0x200);
        assert!(room < 2 * len, "{room} bytes for {len}");
    }
}

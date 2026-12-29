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
    /// For somebody to wake it. A thread that gives its CPU away looks like that too, for the moment between its last instruction and the queue.
    ForAWake,
}
/// How the way along the list of threads ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ListEnd {
    /// At its end: whoever came last is also the last one for the list.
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
        let ends = KernelVa(self.word(memory, KernelVa(threads), self.map.list)?);
        let mut last = ends;
        loop {
            let next = KernelVa(self.word(memory, last, self.map.after)?);
            fence(SeqCst);
            // Whoever leaves the list has nobody behind him either. So the list itself has to say who is its last one.
            let is_last =
                next.0 != 0 || self.word(memory, ends, self.map.before)? == the_last_of(into);
            fence(SeqCst);
            // Another thread may have come to the same place meanwhile, and be the last one there. It has another number.
            let is_the_same = match into.last() {
                Some((links, id)) => self.word(memory, *links, self.map.id)? == id.0,
                None => true,
            };
            let as_it_was = (is_last && is_the_same) || wrong!(TheFirstGapIsTheEnd);
            if !as_it_was {
                return Ok(ListEnd::Changed);
            }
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

/// The last one that was found, as the list's own end has it: 0 if there is none.
fn the_last_of(found: &[(KernelVa, KernelThread)]) -> u64 {
    found.last().map_or(0, |(links, _)| links.0)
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
        before: 8,
        id: 16,
        saved: 24,
        turns: 32,
        state: 40,
        away: 0,
        queued: 2,
    };
    /// Where a second thread is, if there is one.
    const SECOND: u64 = 0x200;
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
            it.put(PAGE + ENDS + MAP.before, KERNEL + LINKS);
            it.put(PAGE + LINKS + MAP.before, KERNEL + ENDS);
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
            self.put(PAGE + SECOND + MAP.before, KERNEL + LINKS);
            self.put(PAGE + SECOND + MAP.id, 8);
            self.put(PAGE + ENDS + MAP.before, KERNEL + SECOND);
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
    /// A thread ends while somebody stands on it, and has nobody behind it any more. The other one is still there.
    #[test]
    fn a_thread_that_ends_is_not_the_lists_end() {
        let all = look(&OneThread::still().and_a_second());
        assert_eq!(
            (all.off.len() + all.away.len(), all.end),
            (2, ListEnd::Whole)
        );

        let leaves = [
            (PAGE + ENDS + MAP.after, KERNEL + SECOND),
            (PAGE + SECOND + MAP.before, 0),
            (PAGE + LINKS + MAP.after, 0),
            (PAGE + LINKS + MAP.before, 0),
        ];
        let memory = OneThread::still().and_a_second();
        memory.changes(PAGE + LINKS + MAP.id, &leaves);
        let end = look(&memory).end;
        assert_eq!(end, ListEnd::Changed, "the second one is missing");

        // Now a new thread gets its place at once, and is the last one of the list.
        let comes = [
            (PAGE + LINKS + MAP.id, 9),
            (PAGE + LINKS + MAP.before, KERNEL + SECOND),
            (PAGE + SECOND + MAP.after, KERNEL + LINKS),
            (PAGE + ENDS + MAP.before, KERNEL + LINKS),
        ];
        let memory = OneThread::still().and_a_second();
        memory.changes(PAGE + LINKS + MAP.id, &[leaves, comes].concat());
        let end = look(&memory).end;
        assert_eq!(end, ListEnd::Changed, "a new one has the first one's place");
    }
    /// The list is a ring, so nobody ever comes to its end. Both of its members have a CPU, so no stack is read.
    #[test]
    fn a_list_without_an_end_is_left() {
        let memory = OneThread::still();
        memory.put(PAGE + LINKS + MAP.after, KERNEL + ENDS);
        memory.put(PAGE + LINKS + MAP.before, KERNEL + ENDS);
        memory.put(PAGE + LINKS + MAP.state, MAP.away);
        let all = look(&memory);
        assert_eq!((all.away.len(), all.end), (MOST_THREADS, ListEnd::TooMany));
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
    /// Whoever is behind a link that leads elsewhere wasn't seen, and that is said.
    #[test]
    fn a_list_that_changes_is_never_whole() {
        let memory = OneThread::still();
        memory.put(PAGE + LINKS + MAP.after, KERNEL + 0x300);
        let all = look(&memory);
        assert_eq!((all.off.len(), all.end), (1, ListEnd::Changed));
        memory.put(PAGE + LINKS + MAP.after, KERNEL + 0x1000);
        assert!(matches!(look(&memory).end, ListEnd::Unreadable(_)));
    }
}

#![no_std]
#![no_main]

//! sched_getaffinity(2): on which CPUs a thread may run. How many the machine has is its own business, and so is how many it could have,
//! which says how much room is enough. So this looks first how much that is, and asks everything else by it.

mod shared;
use shared::*;

const SCHED_GETAFFINITY: u64 = number(204, 123);
/// No machine wants more.
const ROOM: usize = 2 * PAGE;
/// How much Linux writes at a time.
const WORD: u64 = 8;
/// So many bytes have 2^32 bits.
const WRAPS: u64 = 1 << 29;

static mut MEMORY: Memory<ROOM> = Memory([0; ROOM]);
/// Behind it there is a hole.
fn memory() -> &'static mut [u8] {
    // SAFETY: this program has one thread, and each caller is done with it before it calls another.
    unsafe { &mut (*(&raw mut MEMORY)).0 }
}
fn affinity(who: u64, len: u64, to: u64) -> i64 {
    call(SCHED_GETAFFINITY, [who, len, to])
}

/// What this machine wants, and what it says.
struct Machine {
    /// The least room that is enough.
    least: u64,
    /// So many bytes it writes if there is more than enough.
    most: u64,
}
impl Machine {
    fn new() -> Machine {
        let to = memory().as_mut_ptr() as u64;
        let lengths = (1..=ROOM as u64 / WORD).map(|words| words * WORD);
        let mut enough = lengths.filter(|len| affinity(0, *len, to) > 0);
        let Some(least) = enough.next() else {
            stop(
                b"  no room is enough. For all of it: ",
                affinity(0, ROOM as u64, to),
            )
        };
        let most = must(affinity(0, ROOM as u64, to));
        Machine { least, most }
    }
    /// What it's about is printed as 1.
    fn is_least(&self, answer: i64) -> i64 {
        is(answer, self.least.min(self.most))
    }
    fn is_most(&self, answer: i64) -> i64 {
        is(answer, self.most)
    }
    fn how_much_room(&self) {
        let Machine { least, most } = *self;
        let to = memory().as_mut_ptr() as u64;
        title(b"how much room, and does it say how much of that it has filled?");
        say(b"  just enough ", self.is_least(affinity(0, least, to)));
        say(b"  much more ", self.is_most(affinity(0, ROOM as u64, to)));
        say(b"    only whole words ", (most % WORD == 0).into());
        for (words, len) in [
            (&b"  none "[..], 0),
            (b"  1 byte ", 1),
            (b"  4 bytes ", 4),
            (b"  7 bytes ", 7),
            (b"  8 bytes too few ", least - WORD),
            (b"  1 byte too few ", least - 1),
            (b"  1 byte more ", least + 1),
            (b"  4 bytes more ", least + 4),
            (b"  the largest number ", u64::MAX),
            (b"  nothing in the low half ", HIGH),
            (b"  nothing but 4 bytes there ", HIGH | 4),
            (b"  2^32 bits ", WRAPS),
            (b"  twice as many ", 2 * WRAPS),
        ] {
            say(words, affinity(0, len, to));
        }
        for (words, len) in [
            (&b"  enough, and more above the low half "[..], HIGH | least),
            (b"  2^32 bits, and enough ", WRAPS | least),
        ] {
            say(words, self.is_least(affinity(0, len, to)));
        }
        let last = HIGH - WORD;
        say(b"  the most ", self.is_most(affinity(0, last, to)));
        let below_0 = 0u64.wrapping_sub(WORD);
        say(b"  8 below 0 ", self.is_most(affinity(0, below_0, to)));
    }
    fn what_it_writes(&self) {
        title(b"what it writes");
        let len = ROOM as u64;
        let most = self.most as usize;
        memory().fill(OLD);
        must(affinity(0, len, memory().as_mut_ptr() as u64));
        let (cpus, behind) = memory().split_at(most);
        let any = cpus.iter().any(|byte| *byte != 0);
        say(b"  at least one CPU ", any.into());
        say(b"  changed behind it ", changed(behind));
        let mut first = [0; ROOM];
        first[..most].copy_from_slice(cpus);
        // The last place where it fits, though there may be more room in the program's words. One byte further it doesn't.
        let last = memory()[ROOM - most..].as_mut_ptr() as u64;
        memory().fill(OLD);
        let answer = affinity(0, len, last);
        say(b"  right before a hole ", self.is_most(answer));
        let (before, cpus) = memory().split_at(ROOM - most);
        say(b"    changed before it ", changed(before));
        say(b"    the same CPUs ", (*cpus == first[..most]).into());
        say(b"  a byte too far ", affinity(0, len, last + 1));
        memory().fill(OLD);
        let odd = memory()[1..].as_mut_ptr() as u64;
        say(b"  at an odd address ", self.is_most(affinity(0, len, odd)));
        let changes = changed(&memory()[..1]) + changed(&memory()[1 + most..]);
        say(b"    changed beside it ", changes);
        let same = memory()[1..][..most] == first[..most];
        say(b"    the same CPUs ", same.into());
        let to = memory().as_mut_ptr() as u64;
        let anything = [0, len, to, u64::MAX, NOWHERE, 1];
        let answer = call(SCHED_GETAFFINITY, anything);
        say(
            b"  with anything in the other registers ",
            self.is_most(answer),
        );
    }
    /// A thread's number is that of its process, for one that has no other.
    fn whose(&self) {
        let to = memory().as_mut_ptr() as u64;
        let ask = |who| self.is_most(affinity(who, ROOM as u64, to));
        title(b"whose");
        let own = must(call(GETPID, []));
        say(b"  its own, by its number ", ask(own));
        say(b"  0 in the low half, and more above it ", ask(HIGH));
        say(b"  its number, and more above it ", ask(HIGH | own));
        let (told, tell) = (Pipe::new(), Pipe::new());
        let child = fork();
        if child == 0 {
            let (told, tell) = (told.reader(), tell.writer());
            say(b"  a child asks for its parent's ", ask(own));
            tell.give(0);
            told.wait();
            exit(0)
        }
        let (told, tell) = (told.writer(), tell.reader());
        tell.wait();
        say(b"  the child's ", ask(child));
        told.close();
        has_ended(child);
        say(b"  after it has ended ", ask(child));
        ended(child, 0);
        say(b"  after its parent has waited for it ", ask(child));
        for (words, who) in [
            (&b"  a number that nobody can have "[..], NOBODY),
            (b"  -1 ", u64::MAX),
            (b"  the least number ", 1 << 31),
        ] {
            say(words, ask(who));
        }
    }
    fn wrong_places(&self) {
        title(b"a place that is none");
        let hole = memory().as_ptr_range().end as u64;
        for (words, place) in [
            (&b"  address 0 "[..], 0),
            (b"  nothing is there ", NOWHERE),
            (b"  a hole ", hole),
            (b"  the last address ", u64::MAX),
            (b"  the kernel's memory ", KERNELS),
            (b"  one may only read there ", READ_ONLY.as_ptr() as u64),
            (b"  the program's code ", main as *const () as u64),
        ] {
            say(words, affinity(0, self.least, place));
        }
        let changed = changed_where_one_may_only_read();
        say(b"  changed where one may only read ", changed);
    }
    fn two_mistakes(&self) {
        title(b"two mistakes at once");
        let to = memory().as_mut_ptr() as u64;
        say(b"  the room, and who ", affinity(NOBODY, 7, to));
        say(b"  the room, and the place ", affinity(0, 7, NOWHERE));
        say(
            b"  who, and the place ",
            affinity(NOBODY, self.least, NOWHERE),
        );
        say(b"  all three ", affinity(NOBODY, 7, NOWHERE));
    }
}

fn main(_: Start) {
    let machine = Machine::new();
    machine.how_much_room();
    machine.what_it_writes();
    machine.whose();
    machine.wrong_places();
    machine.two_mistakes();
}

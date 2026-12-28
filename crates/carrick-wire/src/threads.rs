//! Where a kernel file keeps its threads, for a tool on the host that looks at them from outside.
use crate::record;

record! {
    /// How to get from the kernel's own record, which lies where [`BootRecord::free_base`](crate::BootRecord::free_base) says, to each of its
    /// threads. A kernel file has one in the section [`SECTION`](ThreadMap::SECTION), and no machine ever loads that. So the kernel can't read
    /// it, and it costs nothing.
    ///
    /// The kernel's crates fill it in with their own `offset_of!`, so nobody works out a layout by hand.
    ///
    /// Bare: each is a count of bytes from where the one before has led to, but for the last two.
    pub struct ThreadMap {
        /// In the kernel's record: a pointer to the kernel.
        pub kernel: u64,
        /// In the kernel: a pointer to the pool of threads.
        pub threads: u64,
        /// In the pool: a pointer to the links of the list itself. Whoever is `after` them is the oldest thread.
        pub list: u64,
        /// In any links: a pointer to the links of the one that was made after it, or 0.
        pub after: u64,
        /// And of the one that was made before it, or 0.
        pub before: u64,
        /// From a thread's own links: its number.
        pub id: u64,
        /// Where its stack was left. Good while no CPU is on it.
        pub saved: u64,
        /// How many turns on a CPU it has begun. If that is the same before and after somebody has read its stack, and the state wasn't
        /// [`away`](ThreadMap::away) in between, then nobody was on that stack.
        pub turns: u64,
        /// One byte: where the scheduler has it.
        pub state: u64,
        /// What that byte is while a CPU has the thread, or before anybody has started it.
        pub away: u64,
        /// And while it waits for a CPU. Any other value says that it sleeps.
        pub queued: u64,
    }
}
impl ThreadMap {
    /// Bare: a name in a file.
    pub const SECTION: &str = ".carrick.threads";
}

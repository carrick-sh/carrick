//! rseq(2): what a thread and the kernel tell each other about its CPU. The page is that of `librseq`, the man-pages have none.
//!
//! Only the first form of the record: 32 bytes. Nobody tells a program of a longer one, so a C library registers this.
use crate::{CpuNumber, FromAnyArg, FromArg, NodeNumber, RegVal, Word, call::only_here::OnlyHere};
use carrick_arch::UserVa;
use carrick_wire::{check, low_half, record, wrong};

record! {
    /// `struct rseq`. The thread's own, in its program's memory.
    pub struct RseqArea {
        pub cpus: RseqCpus,
        /// Where the [`RseqSequence`] is that the thread is in, or 0.
        pub sequence: Word,
        /// Bare: Linux has flags here that nobody uses any more, and doesn't look at them.
        _flags: u32,
        pub place: RseqPlace,
        /// Bare: only fills the record.
        _rest: u32,
    }
    /// `cpu_id_start` and `cpu_id`. The first is always the number of a CPU, so that a program can use it without a look.
    pub struct RseqCpus {
        pub at_first: CpuNumber,
        pub now: CpuNumber,
    }
    /// `node_id` and `mm_cid`. The second is a small number that no other thread of the process has that runs at the same time.
    pub struct RseqPlace {
        pub node: NodeNumber,
        pub concurrency: CpuNumber,
    }
    /// `struct rseq_cs`: a few instructions that a thread does in one go, or begins again somewhere else. Linux 7.0 doesn't look at its
    /// version and its flags. 6.12 ends a program for them.
    pub struct RseqSequence {
        /// Bare: nobody looks at it.
        _version: u32,
        /// Bare: nobody looks at them.
        _flags: u32,
        from: Word,
        /// Bare: a count of bytes, and any number at all.
        len: u64,
        goes_on: Word,
    }
}
record! {
    /// It stands before each place where a thread may go on, and the program says at first what it is. So nobody can send a thread to any
    /// place that he likes, only because he can write to this memory.
    pub struct RseqSignature(u32);
}
impl RseqSignature {
    /// Bare: any number, for whoever keeps it.
    pub const fn get(self) -> u32 {
        self.0
    }
}
impl RseqCpus {
    /// The thread runs there.
    pub const fn on(cpu: CpuNumber) -> RseqCpus {
        RseqCpus {
            at_first: cpu,
            now: cpu,
        }
    }
    /// Nobody writes here any more. `cpu_id` is -1 then.
    pub const NOWHERE: RseqCpus = RseqCpus {
        at_first: CpuNumber(0),
        now: CpuNumber(u32::MAX),
    };
}
impl RseqPlace {
    /// No machine of ours has more than one node. Nor have two threads the same CPU at the same time, so its number will do.
    pub const fn on(cpu: CpuNumber) -> RseqPlace {
        RseqPlace {
            node: NodeNumber(0),
            concurrency: cpu,
        }
    }
    pub const NOWHERE: RseqPlace = RseqPlace::on(CpuNumber(0));
}
impl RseqSequence {
    /// Whether the thread is in the middle of it, if it goes on at `pc`. That may be any number, and so may its beginning and its length:
    /// Linux 7.0 also takes one that goes over the end of all addresses.
    pub fn has(&self, pc: RegVal) -> bool {
        if wrong!(SentBackOutsideIt) {
            return true;
        }
        pc.get().wrapping_sub(self.from.0) < self.len
    }
    /// Where its thread goes on if it was in the middle. `None` is no address that a program can have.
    pub fn goes_on(&self) -> Option<UserVa> {
        self.goes_on.user_va()
    }
    /// Where the [`RseqSignature`] is that this place has to have.
    pub fn signature(&self) -> Word {
        Word(
            self.goes_on
                .0
                .wrapping_sub(size_of::<RseqSignature>() as u64),
        )
    }
}
impl OnlyHere for RseqSignature {}
/// The upper half doesn't count.
impl FromAnyArg for RseqSignature {
    fn from_any_arg(raw: u64) -> RseqSignature {
        RseqSignature(low_half(raw))
    }
}

/// What the call does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RseqAsks {
    Register,
    /// `RSEQ_FLAG_UNREGISTER`
    Unregister,
}
impl OnlyHere for RseqAsks {}
impl FromArg for RseqAsks {
    fn from_arg(raw: u64) -> Option<RseqAsks> {
        match low_half(raw) {
            0 => Some(RseqAsks::Register),
            1 => Some(RseqAsks::Unregister),
            _ => None,
        }
    }
}
/// How long a program says that its record is: 32 bytes, or more of a later one. Nobody uses what comes behind the 32.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RseqLen(u32);
impl RseqLen {
    /// Bare: a count of bytes, for whoever keeps it.
    pub const fn get(self) -> u32 {
        self.0
    }
    /// Whether a record as long as this may begin there. A longer one lies at a multiple of 64.
    pub fn fits_at(self, at: Word) -> bool {
        const FIRST: u32 = 32;
        const { check(size_of::<RseqArea>() == FIRST as usize, "the first form") };
        let align = if self.0 == FIRST { 32 } else { 64 };
        self.0 >= FIRST && at.0.is_multiple_of(align)
    }
}
impl OnlyHere for RseqLen {}
/// The upper half doesn't count.
impl FromAnyArg for RseqLen {
    fn from_any_arg(raw: u64) -> RseqLen {
        RseqLen(low_half(raw))
    }
}

//! What `peer` does, for both sides. It is a guest with no will of its own, so a test can send the host
//! anything as data, and most of all what no kernel would.
use carrick_wire::{BootRecord, Gpa, PersonalityName};

carrick_wire::record! {
    /// One thing to do. A launch's payload is a list of them.
    ///
    /// CPU 0 begins. The list ends at the first step that is all zero, or where no whole step is left. Then
    /// `peer` asks for the next command.
    pub struct Step {
        /// One of the constants below.
        pub what: u32,
        pub n: u32,
        pub bytes: [u8; 128],
    }
}
impl Step {
    pub const END: u32 = 0;
    /// From here on, CPU `n` goes on. It has seen everything that was done before.
    pub const ON: u32 = 1;
    /// The bytes go into slot `n` as they are.
    pub const WRITE: u32 = 2;
    /// The number `n` goes into this CPU's outbox, and nobody hears of it yet.
    pub const PUSH: u32 = 3;
    /// This CPU's outbox says that `n` more were sent, and nobody has written them.
    pub const CLAIM: u32 = 4;
    /// The bytes go to [`data`], `n` bytes in.
    pub const PUT: u32 = 5;
    /// Rings the doorbell, once.
    pub const RING: u32 = 6;
    /// Sleeps until `n` more replies have come to this CPU. More than that is a mistake of the host.
    pub const WAIT: u32 = 7;
    /// The last reply to slot `n` must be this: a count of 64 bits, and an error of 32.
    pub const EXPECT: u32 = 8;
    /// This CPU halts with `n`.
    pub const HALT: u32 = 9;
    /// This CPU panics, with the bytes for a text.
    pub const PANIC: u32 = 10;
    /// The bytes go into every slot, and this CPU sends them all.
    pub const ALL: u32 = 11;
    /// The machine's seed goes to [`data`], `n` bytes in.
    pub const SEED: u32 = 12;
    /// This CPU sends slot `n` in the name of CPU 0, over and over, and CPU 0 rings, over and over. Neither
    /// does anything else any more.
    pub const FLOOD: u32 = 13;
    /// This CPU sends slot `n`, waits for the answer, and sends it again, until the answer has an error. After
    /// a thousand times it panics.
    pub const REPEAT: u32 = 14;
    /// Sleeps until one more reply has come to this CPU. CPU 0 sends slot `n` once this one has looked and found
    /// nothing, and waits for its own answer. So if that is what the reply waits for, it has to wake this CPU.
    pub const SLEEP: u32 = 15;
    /// Doesn't look for replies before `n` of them are there. So this CPU is as late as one can be.
    pub const LATE: u32 = 16;
    /// The `Close` in slot `n` says how many requests about its stream went out before it. This adds those of the last `REPEAT`,
    /// because no script can know how many that were.
    pub const REPEATED: u32 = 17;
}

pub const PERSONALITY: PersonalityName = PersonalityName::of(b"peer");
/// The slot in which it asks for commands.
pub const COMMANDS: u32 = 0;
/// How long a command can be, with its payload.
pub const COMMAND_LEN: u32 = 1 << 20;
const DATA_LEN: u64 = 1 << 20;

/// Memory that nothing else uses, for whatever a request is about. It is at the end of RAM.
pub const fn data(ram_end: u64) -> Gpa {
    Gpa(ram_end - DATA_LEN)
}
/// Where commands arrive.
pub const fn commands(record: &BootRecord) -> Gpa {
    let ram_end = record.ram_base + record.ram_len;
    Gpa(data(ram_end).0 - COMMAND_LEN as u64)
}

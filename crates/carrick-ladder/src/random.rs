//! Random sequences of Linux system calls compared between real Linux and carrick (#5193).
//!
//! # Trace descriptor (`TRACE_FD = 200`)
//! `play.rs` writes one line per step to `TRACE_FD = 200`. Calls that could reach it
//! (`close`, `dup2`, `dup3`, `close_range`, `fcntl`, `ioctl`, `read`, `write`, `readv`, `writev`,
//! `poll`, `ppoll`, `fstat`, `fstatfs`, `lseek`, `getpeername`) are prevented from targeting it:
//! `play.rs` remaps raw `TRACE_FD` to `TRACE_FD + 1`, and the generator never spans `TRACE_FD`
//! in `close_range` or targets `TRACE_FD` in `dup2`/`dup3`.
#[cfg(target_os = "linux")]
pub mod night;

use crate::programs::TargetArch;
#[cfg(target_os = "linux")]
use crate::{
    programs::{self, ProgramKind, Spec},
    run::{ANSWERS, image_of, runs, watched},
};
#[cfg(target_os = "linux")]
use carrick::{End, How, Machine, Stdin, Stdio, System};
#[cfg(target_os = "linux")]
use carrick_wire::{Count, Event};
use carrick_wire::{Writer, record, wrong};
use std::{collections::BTreeMap, fmt};
#[cfg(target_os = "linux")]
use std::{
    fs,
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::PathBuf,
    process::Stdio as OsStdio,
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

pub const TRACE_FD: u64 = 200;
pub const SLOTS: usize = 16;
pub const RAW_SLOT: u8 = 255;

/// Fixed `RLIMIT_NOFILE` soft limit held on both real Linux and carrick.
pub const FIXED_NOFILE: u64 = 1024;

/// 1 in `HANG_SHARE_DENOM` seeds deliberately constructs a sequence that waits forever
/// (blocking `read`, `readv`, `ppoll`, or `write` on a full pipe).
pub const HANG_SHARE_DENOM: u64 = 10;

/// Fixed seed budget for proving that `random-calls` catches all planted descriptor/pipe mistakes
/// (including the 4 reviewer mistakes) from fresh sequential seeds.
pub const PLANTED_BUDGET: u64 = 700;

/// It stops the kernel as soon as a program has ended. `random-calls` has to notice that too, and its log mustn't say how.
pub const PLANTED_STOP: &str = "carrick_kernel::ProcessKeepsItsSpace";

/// Fixed seeds chosen so that `fixed_seeds_match_linux` catches all 14 planted descriptor/pipe
/// mistakes (the 10 existing ones plus the 4 reviewer mistakes) and exercises all 4 deliberate
/// hanging variants (`read`, `readv`, `ppoll`, full-pipe `write`).
pub const FIXED_SEEDS: &[u64] = &[1, 2, 10, 13, 15, 17, 20, 30, 36, 40, 50, 112, 195, 432, 655];

/// Returns true when more than 1 in 100 sequences were discarded because two Linux runs differed.
pub fn exceeds_discard_limit(discarded: u64, total: u64) -> bool {
    if wrong!(DiscardLimitIgnored) {
        return false;
    }
    total > 0 && discarded * 100 > total
}

/// Returns true when more than 1 in 100 sequences stopped early on Linux < 7.0 due to a known
/// pre-7.0 pipe habit (`docs/linux.md`: "A pipe after a `write` that failed with EFAULT").
pub fn exceeds_stopped_early_limit(stopped: u64, total: u64) -> bool {
    if wrong!(StoppedEarlyLimitIgnored) {
        return false;
    }
    total > 0 && stopped * 100 > total
}

/// Planted descriptor and pipe mistakes in `carrick-guest-linux` that `random-calls` must catch
/// within [`PLANTED_BUDGET`] seeds, with their own tests switched off.
pub const PLANTED_MISTAKES: &[&str] = &[
    "carrick_guest_linux::NumberFromTheTop",
    "carrick_guest_linux::PipeForgetsItsFlags",
    "carrick_guest_linux::PipeMarksItsEnds",
    "carrick_guest_linux::AWriterForgetsItsFlags",
    "carrick_kernel::ASmallPipeLosesPages",
    "carrick_guest_linux::RangeHasNoEnd",
    "carrick_guest_linux::CloseRangeAlwaysCloses",
    "carrick_guest_linux::DupKeepsCloseOnExec",
    "carrick_kernel::OnlyTheFirstPageIsReady",
    "carrick_kernel::EndBeforeTheBytes",
    "carrick_kernel::AWatcherIsBlindAfterAFailedWrite",
    "carrick_kernel::BlockingReadNeverWaits",
    "carrick_guest_linux::PollHidesBytesAfterHangUp",
    "carrick_guest_linux::GetFlForgetsAppend",
];

pub const OP_PIPE2: u8 = 1;
pub const OP_PIPE: u8 = 2;
pub const OP_DUP: u8 = 3;
pub const OP_DUP2: u8 = 4;
pub const OP_DUP3: u8 = 5;
pub const OP_CLOSE: u8 = 6;
pub const OP_CLOSE_RANGE: u8 = 7;
pub const OP_FCNTL: u8 = 8;
pub const OP_IOCTL: u8 = 9;
pub const OP_READ: u8 = 10;
pub const OP_WRITE: u8 = 11;
pub const OP_READV: u8 = 12;
pub const OP_WRITEV: u8 = 13;
pub const OP_POLL: u8 = 14;
pub const OP_PPOLL: u8 = 15;
pub const OP_FSTAT: u8 = 16;
pub const OP_FSTATFS: u8 = 17;
pub const OP_LSEEK: u8 = 18;
pub const OP_GETPEERNAME: u8 = 19;
pub const OP_IGNORE_SIGPIPE: u8 = 20;

pub const PTR_VALID: u8 = 0;
pub const PTR_NOWHERE: u8 = 1;
pub const PTR_KERNELS: u8 = 2;
pub const PTR_READONLY: u8 = 3;
pub const PTR_HALF: u8 = 4;

const O_NONBLOCK: u64 = 0o4000;
const O_CLOEXEC: u64 = 0o2000000;
const O_APPEND: u64 = 0o2000;

const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;
const F_SETPIPE_SZ: u64 = 1031;
const F_GETPIPE_SZ: u64 = 1032;

const FIONREAD: u64 = 0x541B;
const FIONBIO: u64 = 0x5421;
const FIONCLEX: u64 = 0x5450;
const FIOCLEX: u64 = 0x5451;
const TIOCGWINSZ: u64 = 0x5413;

const CLOSE_RANGE_CLOEXEC: u64 = 4;

record! {
    struct Header {
        magic: [u8; 4],
        version: u16,
        count: u16,
    }
    struct BatchItem {
        seed: u64,
        byte_len: u32,
        _pad: u32,
    }
    pub struct Step {
        pub op: u8,
        pub flags: u8,
        pub slot_a: u8,
        pub slot_b: u8,
        pub slot_out: u8,
        pub slot_out2: u8,
        pub aux: u16,
        pub arg0: u64,
        pub arg1: u64,
        pub arg2: u64,
        pub arg3: u64,
    }
}

/// Deterministic PRNG (SplitMix64) so a seed always produces the exact same sequence.
#[derive(Clone, Debug)]
pub struct Rng {
    state: u64,
}
impl Rng {
    pub const fn new(seed: u64) -> Rng {
        Rng { state: seed }
    }
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn range(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }
    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.range(items.len())]
    }
    pub fn chance(&mut self, num: usize, den: usize) -> bool {
        self.range(den) < num
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotKind {
    Empty,
    PipeRead { file_id: u32, nonblock: bool },
    PipeWrite { file_id: u32, nonblock: bool },
}

impl SlotKind {
    fn file_id(self) -> Option<u32> {
        match self {
            SlotKind::Empty => None,
            SlotKind::PipeRead { file_id, .. } | SlotKind::PipeWrite { file_id, .. } => {
                Some(file_id)
            }
        }
    }
}

/// A generated sequence of system call steps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sequence {
    pub steps: Vec<Step>,
}

impl Sequence {
    pub fn encode(&self) -> Vec<u8> {
        let len = size_of::<Header>() + self.steps.len() * size_of::<Step>();
        let mut buf = vec![0u8; len];
        let mut w = Writer::new(&mut buf);
        let header = Header {
            magic: *b"CSEQ",
            version: 1,
            count: self.steps.len() as u16,
        };
        w.put(&header).expect("header fits");
        for step in &self.steps {
            w.put(step).expect("step fits");
        }
        buf
    }

    pub fn format_human(&self) -> String {
        let mut out = String::new();
        for (i, s) in self.steps.iter().enumerate() {
            out.push_str(&format!("{i:2}: {}\n", format_step(s)));
        }
        out
    }
}

/// Encodes a batch of non-hanging sequences (`CBAT`) for `play.rs` to execute in sequence
/// (each in a forked child). Used by `programs/facts/play.rs` where the whole batch must exit 0.
pub fn encode_batch(first_seed: u64, count: u16, arch: TargetArch) -> Vec<u8> {
    let encoded: Vec<(u64, Vec<u8>)> = (0..u64::from(count))
        .map(|i| {
            let seed = first_seed + i;
            (seed, generate_pipes_nonhanging(seed, arch).encode())
        })
        .collect();
    let total = size_of::<Header>()
        + encoded
            .iter()
            .map(|(_, bytes)| 12 + bytes.len())
            .sum::<usize>();
    let mut buf = vec![0u8; total];
    let mut w = Writer::new(&mut buf);
    w.put(&Header {
        magic: *b"CBAT",
        version: 1,
        count,
    })
    .expect("batch header fits");
    for (seed, bytes) in &encoded {
        // 12-byte item header: seed (u64) + byte_len (u32), matching `play.rs`.
        let item = BatchItem {
            seed: *seed,
            byte_len: bytes.len() as u32,
            _pad: 0,
        };
        w.bytes(&carrick_wire::bytes_of(&item)[..12])
            .expect("item header fits");
        w.bytes(bytes).expect("sequence bytes fit");
    }
    buf
}

fn fmt_fd(slot: u8, raw: u64) -> String {
    if (slot as usize) < SLOTS {
        format!("s{slot}")
    } else {
        format!("{}", raw as i64)
    }
}

fn fmt_ptr(kind: u8) -> &'static str {
    match kind {
        PTR_VALID => "buf",
        PTR_NOWHERE => "NOWHERE",
        PTR_KERNELS => "KERNELS",
        PTR_READONLY => "READONLY",
        PTR_HALF => "HALF",
        _ => "?",
    }
}

pub fn format_step(s: &Step) -> String {
    match s.op {
        OP_PIPE2 => format!(
            "pipe2({}, flags={:#x}) -> (s{}, s{})",
            fmt_ptr(s.flags),
            s.arg0,
            s.slot_out,
            s.slot_out2
        ),
        OP_PIPE => format!(
            "pipe({}) -> (s{}, s{})",
            fmt_ptr(s.flags),
            s.slot_out,
            s.slot_out2
        ),
        OP_DUP => format!("dup({}) -> s{}", fmt_fd(s.slot_a, s.arg0), s.slot_out),
        OP_DUP2 => format!(
            "dup2({}, {}) -> s{}",
            fmt_fd(s.slot_a, s.arg0),
            fmt_fd(s.slot_b, s.arg1),
            s.slot_out
        ),
        OP_DUP3 => format!(
            "dup3({}, {}, flags={:#x}) -> s{}",
            fmt_fd(s.slot_a, s.arg0),
            fmt_fd(s.slot_b, s.arg1),
            s.arg2,
            s.slot_out
        ),
        OP_CLOSE => format!("close({})", fmt_fd(s.slot_a, s.arg0)),
        OP_CLOSE_RANGE => format!("close_range({}, {}, flags={:#x})", s.arg0, s.arg1, s.arg2),
        OP_FCNTL => format!(
            "fcntl({}, cmd={}, arg={:#x}) -> s{}",
            fmt_fd(s.slot_a, s.arg0),
            s.arg1,
            s.arg2,
            s.slot_out
        ),
        OP_IOCTL => format!(
            "ioctl({}, req={:#x}, {}, arg={:#x})",
            fmt_fd(s.slot_a, s.arg0),
            s.arg1,
            fmt_ptr(s.flags),
            s.arg2
        ),
        OP_READ => format!(
            "read({}, {}, len={})",
            fmt_fd(s.slot_a, s.arg0),
            fmt_ptr(s.flags),
            s.arg1
        ),
        OP_WRITE => format!(
            "write({}, {}, len={}, pat={:#x})",
            fmt_fd(s.slot_a, s.arg0),
            fmt_ptr(s.flags),
            s.arg1,
            s.aux
        ),
        OP_READV => format!(
            "readv({}, iovcnt={}, l0={}, l1={}, ptr={}, bad_iov={})",
            fmt_fd(s.slot_a, s.arg0),
            s.aux,
            s.arg1,
            s.arg2,
            fmt_ptr(s.flags),
            s.arg3
        ),
        OP_WRITEV => format!(
            "writev({}, iovcnt={}, l0={}, l1={}, ptr={}, bad_iov={})",
            fmt_fd(s.slot_a, s.arg0),
            s.aux,
            s.arg1,
            s.arg2,
            fmt_ptr(s.flags),
            s.arg3 & 1
        ),
        OP_POLL => format!(
            "poll([({}, ev={:#x}), ({}, ev={:#x})], nfds={}, {})",
            fmt_fd(s.slot_a, s.arg0),
            s.arg2 & 0xffff,
            fmt_fd(s.slot_b, s.arg1),
            (s.arg2 >> 16) & 0xffff,
            s.aux,
            fmt_ptr(s.flags)
        ),
        OP_PPOLL => format!(
            "ppoll([({}, ev={:#x}), ({}, ev={:#x})], nfds={}, {})",
            fmt_fd(s.slot_a, s.arg0),
            s.arg2 & 0xffff,
            fmt_fd(s.slot_b, s.arg1),
            (s.arg2 >> 16) & 0xffff,
            s.aux,
            fmt_ptr(s.flags)
        ),
        OP_FSTAT => format!("fstat({}, {})", fmt_fd(s.slot_a, s.arg0), fmt_ptr(s.flags)),
        OP_FSTATFS => format!(
            "fstatfs({}, {})",
            fmt_fd(s.slot_a, s.arg0),
            fmt_ptr(s.flags)
        ),
        OP_LSEEK => format!(
            "lseek({}, off={}, whence={})",
            fmt_fd(s.slot_a, s.arg0),
            s.arg1 as i64,
            s.arg2
        ),
        OP_GETPEERNAME => format!(
            "getpeername({}, {})",
            fmt_fd(s.slot_a, s.arg0),
            fmt_ptr(s.flags)
        ),
        OP_IGNORE_SIGPIPE => "ignore_sigpipe()".to_owned(),
        other => format!("op({other})"),
    }
}

fn empty_step(op: u8) -> Step {
    Step {
        op,
        flags: PTR_VALID,
        slot_a: RAW_SLOT,
        slot_b: RAW_SLOT,
        slot_out: RAW_SLOT,
        slot_out2: RAW_SLOT,
        aux: 0,
        arg0: 0,
        arg1: 0,
        arg2: 0,
        arg3: 0,
    }
}

fn set_nonblock_all(slots: &mut [SlotKind; SLOTS], target_id: u32, nb: bool) {
    for slot in slots.iter_mut() {
        *slot = match *slot {
            SlotKind::PipeRead { file_id, .. } if file_id == target_id => SlotKind::PipeRead {
                file_id,
                nonblock: nb,
            },
            SlotKind::PipeWrite { file_id, .. } if file_id == target_id => SlotKind::PipeWrite {
                file_id,
                nonblock: nb,
            },
            other @ (SlotKind::Empty | SlotKind::PipeRead { .. } | SlotKind::PipeWrite { .. }) => {
                other
            }
        };
    }
}

/// Generates a random sequence of descriptor & pipe calls for a single process.
/// When `seed % HANG_SHARE_DENOM == 0`, the sequence deliberately ends in a blocking call
/// that waits forever (`read`, `readv`, `ppoll`, or `write` on a full pipe).
pub fn generate_pipes(seed: u64, arch: TargetArch) -> Sequence {
    generate_pipes_inner(seed, arch, seed.is_multiple_of(HANG_SHARE_DENOM))
}

/// Generates a non-hanging sequence for `CBAT` batch mode (used by `play.json`).
pub fn generate_pipes_nonhanging(seed: u64, arch: TargetArch) -> Sequence {
    generate_pipes_inner(seed, arch, false)
}

fn generate_pipes_inner(seed: u64, arch: TargetArch, wants_hang: bool) -> Sequence {
    let mut rng = Rng::new(seed);
    let len = if wants_hang {
        6 + rng.range(10)
    } else {
        8 + rng.range(28)
    };
    let mut steps = Vec::with_capacity(len + 8);
    let mut slots = [SlotKind::Empty; SLOTS];
    let mut next_file_id = 1u32;

    // Ignore SIGPIPE so PID 1 (carrick) and non-PID-1 (host Linux) both observe EPIPE.
    steps.push(empty_step(OP_IGNORE_SIGPIPE));

    // Start with 1 or 2 pipes so later steps immediately have live descriptors to reuse.
    let initial_pipes = 1 + rng.range(2);
    for p in 0..initial_pipes {
        let mut s = empty_step(OP_PIPE2);
        let nonblock = rng.chance(3, 4);
        let cloexec = rng.chance(1, 2);
        s.arg0 = (if nonblock { O_NONBLOCK } else { 0 }) | (if cloexec { O_CLOEXEC } else { 0 });
        s.slot_out = (p * 2) as u8;
        s.slot_out2 = (p * 2 + 1) as u8;
        let id_r = next_file_id;
        let id_w = next_file_id + 1;
        next_file_id += 2;
        slots[p * 2] = SlotKind::PipeRead {
            file_id: id_r,
            nonblock,
        };
        slots[p * 2 + 1] = SlotKind::PipeWrite {
            file_id: id_w,
            nonblock,
        };
        steps.push(s);
    }

    let raw_fds: &[u64] = &[
        0,
        1,
        2,
        3,
        4,
        5,
        10,
        50,
        199,
        201,
        1023,
        1024,
        (-1i64) as u64,
        (-9i64) as u64,
        u32::MAX as u64,
        u64::MAX,
    ];

    for _ in 0..len {
        let live: Vec<usize> = slots
            .iter()
            .enumerate()
            .filter_map(|(i, k)| (*k != SlotKind::Empty).then_some(i))
            .collect();
        let nonblock_reads: Vec<usize> = slots
            .iter()
            .enumerate()
            .filter_map(|(i, k)| {
                matches!(k, SlotKind::PipeRead { nonblock: true, .. }).then_some(i)
            })
            .collect();
        let nonblock_writes: Vec<usize> = slots
            .iter()
            .enumerate()
            .filter_map(|(i, k)| {
                matches!(k, SlotKind::PipeWrite { nonblock: true, .. }).then_some(i)
            })
            .collect();

        let pick_any_fd = |rng: &mut Rng| -> (u8, u64) {
            if !live.is_empty() && rng.chance(3, 4) {
                (rng.pick(&live) as u8, 0)
            } else if rng.chance(1, 2) {
                (rng.range(SLOTS) as u8, 0)
            } else {
                (RAW_SLOT, rng.pick(raw_fds))
            }
        };

        let pick_ptr = |rng: &mut Rng| -> u8 {
            if rng.chance(4, 5) {
                PTR_VALID
            } else {
                rng.pick(&[PTR_NOWHERE, PTR_KERNELS, PTR_READONLY, PTR_HALF])
            }
        };

        let choice = rng.range(19);
        let step = match choice {
            0 => {
                // pipe2
                let mut s = empty_step(OP_PIPE2);
                s.flags = pick_ptr(&mut rng);
                s.aux = rng.pick(&[0, 1]);
                let flag_choices: &[u64] = &[
                    0,
                    O_NONBLOCK,
                    O_CLOEXEC,
                    O_NONBLOCK | O_CLOEXEC,
                    1,
                    0x100,
                    u32::MAX as u64,
                ];
                s.arg0 = rng.pick(flag_choices);
                let out_r = rng.range(SLOTS);
                let out_w = rng.range(SLOTS);
                s.slot_out = out_r as u8;
                s.slot_out2 = out_w as u8;
                if s.flags == PTR_VALID && (s.arg0 & !(O_NONBLOCK | O_CLOEXEC)) == 0 {
                    let nb = (s.arg0 & O_NONBLOCK) != 0;
                    let id_r = next_file_id;
                    let id_w = next_file_id + 1;
                    next_file_id += 2;
                    slots[out_r] = SlotKind::PipeRead {
                        file_id: id_r,
                        nonblock: nb,
                    };
                    slots[out_w] = SlotKind::PipeWrite {
                        file_id: id_w,
                        nonblock: nb,
                    };
                }
                s
            }
            1 if arch == TargetArch::X86_64 => {
                // pipe (x86-64 only)
                let mut s = empty_step(OP_PIPE);
                s.flags = pick_ptr(&mut rng);
                s.aux = rng.pick(&[0, 1]);
                let out_r = rng.range(SLOTS);
                let out_w = rng.range(SLOTS);
                s.slot_out = out_r as u8;
                s.slot_out2 = out_w as u8;
                if s.flags == PTR_VALID {
                    let id_r = next_file_id;
                    let id_w = next_file_id + 1;
                    next_file_id += 2;
                    slots[out_r] = SlotKind::PipeRead {
                        file_id: id_r,
                        nonblock: false,
                    };
                    slots[out_w] = SlotKind::PipeWrite {
                        file_id: id_w,
                        nonblock: false,
                    };
                }
                s
            }
            2 => {
                // dup
                let mut s = empty_step(OP_DUP);
                let (sa, a0) = pick_any_fd(&mut rng);
                s.slot_a = sa;
                s.arg0 = a0;
                let dst = rng.range(SLOTS);
                s.slot_out = dst as u8;
                if (sa as usize) < SLOTS && slots[sa as usize] != SlotKind::Empty {
                    slots[dst] = slots[sa as usize];
                }
                s
            }
            3 if arch == TargetArch::X86_64 => {
                // dup2
                let mut s = empty_step(OP_DUP2);
                let (sa, a0) = pick_any_fd(&mut rng);
                s.slot_a = sa;
                s.arg0 = a0;
                if rng.chance(1, 3) {
                    s.slot_b = sa;
                    s.arg1 = a0;
                } else {
                    s.slot_b = RAW_SLOT;
                    s.arg1 =
                        rng.pick(&[0, 1, 2, 3, 4, 5, 8, 15, 40, 199, 1023, 1024, (-1i64) as u64]);
                }
                let dst = rng.range(SLOTS);
                s.slot_out = dst as u8;
                let src_nb = (sa as usize) < SLOTS
                    && matches!(
                        slots[sa as usize],
                        SlotKind::PipeRead { nonblock: true, .. }
                            | SlotKind::PipeWrite { nonblock: true, .. }
                    );
                if s.slot_b == RAW_SLOT && s.arg1 < 1024 && !src_nb {
                    for slot in &mut slots {
                        *slot = match *slot {
                            SlotKind::PipeRead { file_id, .. } => SlotKind::PipeRead {
                                file_id,
                                nonblock: false,
                            },
                            SlotKind::PipeWrite { file_id, .. } => SlotKind::PipeWrite {
                                file_id,
                                nonblock: false,
                            },
                            SlotKind::Empty => SlotKind::Empty,
                        };
                    }
                }
                if (sa as usize) < SLOTS && slots[sa as usize] != SlotKind::Empty && s.arg1 < 1024 {
                    slots[dst] = slots[sa as usize];
                }
                s
            }
            4 => {
                // dup3
                let mut s = empty_step(OP_DUP3);
                let (sa, a0) = pick_any_fd(&mut rng);
                s.slot_a = sa;
                s.arg0 = a0;
                if rng.chance(1, 3) {
                    s.slot_b = sa;
                    s.arg1 = a0;
                } else {
                    s.slot_b = RAW_SLOT;
                    s.arg1 = rng.pick(&[0, 1, 2, 3, 4, 5, 9, 20, 199, 1023, 1024, (-1i64) as u64]);
                }
                s.arg2 = rng.pick(&[0, O_CLOEXEC, O_NONBLOCK, 1, u32::MAX as u64]);
                let dst = rng.range(SLOTS);
                s.slot_out = dst as u8;
                let src_nb = (sa as usize) < SLOTS
                    && matches!(
                        slots[sa as usize],
                        SlotKind::PipeRead { nonblock: true, .. }
                            | SlotKind::PipeWrite { nonblock: true, .. }
                    );
                if s.slot_b == RAW_SLOT
                    && (s.arg2 == 0 || s.arg2 == O_CLOEXEC)
                    && s.arg1 < 1024
                    && !src_nb
                {
                    for slot in &mut slots {
                        *slot = match *slot {
                            SlotKind::PipeRead { file_id, .. } => SlotKind::PipeRead {
                                file_id,
                                nonblock: false,
                            },
                            SlotKind::PipeWrite { file_id, .. } => SlotKind::PipeWrite {
                                file_id,
                                nonblock: false,
                            },
                            SlotKind::Empty => SlotKind::Empty,
                        };
                    }
                }
                if (sa as usize) < SLOTS
                    && slots[sa as usize] != SlotKind::Empty
                    && (s.arg2 == 0 || s.arg2 == O_CLOEXEC)
                    && s.arg1 < 1024
                {
                    slots[dst] = slots[sa as usize];
                }
                s
            }
            5 => {
                // close
                let mut s = empty_step(OP_CLOSE);
                let (sa, a0) = pick_any_fd(&mut rng);
                s.slot_a = sa;
                s.arg0 = a0;
                if (sa as usize) < SLOTS {
                    slots[sa as usize] = SlotKind::Empty;
                }
                s
            }
            6 => {
                // close_range (never spans TRACE_FD = 200)
                let mut s = empty_step(OP_CLOSE_RANGE);
                let first = rng.pick(&[0u64, 3, 4, 5, 10, 50, 199, 201, 500, u32::MAX as u64]);
                let last = if first >= 201 {
                    rng.pick(&[201u64, 300, 1024, u32::MAX as u64])
                } else {
                    rng.pick(&[0u64, 2, 4, 8, 20, 199])
                };
                s.arg0 = first;
                s.arg1 = last;
                s.arg2 = rng.pick(&[0, CLOSE_RANGE_CLOEXEC, 1, 0x10]);
                if s.arg2 == 0 && first <= last && first < 200 {
                    slots.fill(SlotKind::Empty);
                }
                s
            }
            7 => {
                // fcntl
                let mut s = empty_step(OP_FCNTL);
                let (sa, a0) = pick_any_fd(&mut rng);
                s.slot_a = sa;
                s.arg0 = a0;
                let cmd = rng.pick(&[
                    F_DUPFD,
                    F_DUPFD_CLOEXEC,
                    F_GETFD,
                    F_SETFD,
                    F_GETFL,
                    F_SETFL,
                    F_GETPIPE_SZ,
                    F_SETPIPE_SZ,
                    F_SETPIPE_SZ,
                ]);
                s.arg1 = cmd;
                s.arg2 = match cmd {
                    F_DUPFD | F_DUPFD_CLOEXEC => {
                        rng.pick(&[0, 3, 5, 10, 199, 201, 1024, (-1i64) as u64])
                    }
                    F_SETFD => rng.pick(&[0, 1, 0xff, u32::MAX as u64]),
                    F_SETFL => rng.pick(&[0, O_NONBLOCK, O_APPEND, O_NONBLOCK | O_APPEND, 1, 2]),
                    F_SETPIPE_SZ => rng.pick(&[
                        0,
                        1,
                        4096,
                        4096,
                        4096,
                        8192,
                        16384,
                        65536,
                        1048576,
                        2097152,
                        (-1i64) as u64,
                    ]),
                    _ => 0,
                };
                let dst = rng.range(SLOTS);
                s.slot_out = dst as u8;
                if cmd == F_SETFL {
                    let nb = (s.arg2 & O_NONBLOCK) != 0;
                    if (sa as usize) < SLOTS {
                        if let Some(fid) = slots[sa as usize].file_id() {
                            set_nonblock_all(&mut slots, fid, nb);
                        }
                    } else if !nb {
                        for slot in &mut slots {
                            *slot = match *slot {
                                SlotKind::PipeRead { file_id, .. } => SlotKind::PipeRead {
                                    file_id,
                                    nonblock: false,
                                },
                                SlotKind::PipeWrite { file_id, .. } => SlotKind::PipeWrite {
                                    file_id,
                                    nonblock: false,
                                },
                                SlotKind::Empty => SlotKind::Empty,
                            };
                        }
                    }
                } else if (sa as usize) < SLOTS
                    && (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC)
                    && slots[sa as usize] != SlotKind::Empty
                    && s.arg2 < 1024
                {
                    slots[dst] = slots[sa as usize];
                }
                s
            }
            8 => {
                // ioctl
                let mut s = empty_step(OP_IOCTL);
                let (sa, a0) = pick_any_fd(&mut rng);
                s.slot_a = sa;
                s.arg0 = a0;
                s.arg1 = rng.pick(&[FIONREAD, FIONBIO, FIOCLEX, FIONCLEX, TIOCGWINSZ]);
                s.flags = pick_ptr(&mut rng);
                s.aux = rng.pick(&[0, 1]);
                s.arg2 = rng.pick(&[0, 1, 2, (-1i64) as u64]);
                if s.arg1 == FIONBIO && s.flags == PTR_VALID {
                    let nb = (s.arg2 as i32) != 0;
                    if (sa as usize) < SLOTS {
                        if let Some(fid) = slots[sa as usize].file_id() {
                            set_nonblock_all(&mut slots, fid, nb);
                        }
                    } else if !nb {
                        for slot in &mut slots {
                            *slot = match *slot {
                                SlotKind::PipeRead { file_id, .. } => SlotKind::PipeRead {
                                    file_id,
                                    nonblock: false,
                                },
                                SlotKind::PipeWrite { file_id, .. } => SlotKind::PipeWrite {
                                    file_id,
                                    nonblock: false,
                                },
                                SlotKind::Empty => SlotKind::Empty,
                            };
                        }
                    }
                }
                s
            }
            9 | 10 => {
                // write (only non-zero length on known non-blocking write ends)
                let mut s = empty_step(OP_WRITE);
                if !nonblock_writes.is_empty() && rng.chance(3, 4) {
                    s.slot_a = rng.pick(&nonblock_writes) as u8;
                    s.arg1 = rng.pick(&[0, 1, 5, 16, 64, 512, 4096, 4097, 8192]);
                } else {
                    let (sa, a0) = pick_any_fd(&mut rng);
                    s.slot_a = sa;
                    s.arg0 = a0;
                    s.arg1 = 0;
                }
                s.flags = pick_ptr(&mut rng);
                s.aux = (rng.next_u64() & 0xff) as u16;
                s
            }
            11 | 12 => {
                // read (only non-zero length on known non-blocking read ends)
                let mut s = empty_step(OP_READ);
                if !nonblock_reads.is_empty() && rng.chance(3, 4) {
                    s.slot_a = rng.pick(&nonblock_reads) as u8;
                    s.arg1 = rng.pick(&[0, 1, 4, 16, 64, 512, 4096, 8192]);
                } else {
                    let (sa, a0) = pick_any_fd(&mut rng);
                    s.slot_a = sa;
                    s.arg0 = a0;
                    s.arg1 = 0;
                }
                s.flags = pick_ptr(&mut rng);
                s
            }
            13 => {
                // writev
                let mut s = empty_step(OP_WRITEV);
                if !nonblock_writes.is_empty() && rng.chance(3, 4) {
                    s.slot_a = rng.pick(&nonblock_writes) as u8;
                    s.arg1 = rng.pick(&[0, 1, 8, 64, 1024]);
                    s.arg2 = rng.pick(&[0, 1, 8, 64, 1024]);
                } else {
                    let (sa, a0) = pick_any_fd(&mut rng);
                    s.slot_a = sa;
                    s.arg0 = a0;
                    s.arg1 = 0;
                    s.arg2 = 0;
                }
                s.aux = rng.pick(&[0, 1, 2]);
                s.flags = pick_ptr(&mut rng);
                s.arg3 = ((rng.next_u64() & 0xff) << 8) | if rng.chance(1, 8) { 1 } else { 0 };
                s
            }
            14 => {
                // readv
                let mut s = empty_step(OP_READV);
                if !nonblock_reads.is_empty() && rng.chance(3, 4) {
                    s.slot_a = rng.pick(&nonblock_reads) as u8;
                    s.arg1 = rng.pick(&[0, 1, 8, 64, 1024]);
                    s.arg2 = rng.pick(&[0, 1, 8, 64, 1024]);
                } else {
                    let (sa, a0) = pick_any_fd(&mut rng);
                    s.slot_a = sa;
                    s.arg0 = a0;
                    s.arg1 = 0;
                    s.arg2 = 0;
                }
                s.aux = rng.pick(&[0, 1, 2]);
                s.flags = pick_ptr(&mut rng);
                s.arg3 = if rng.chance(1, 8) { 1 } else { 0 };
                s
            }
            15 => {
                // poll / ppoll (always timeout 0)
                let op = if arch == TargetArch::X86_64 && rng.chance(1, 2) {
                    OP_POLL
                } else {
                    OP_PPOLL
                };
                let mut s = empty_step(op);
                let (sa, a0) = pick_any_fd(&mut rng);
                let (sb, a1) = pick_any_fd(&mut rng);
                s.slot_a = sa;
                s.arg0 = a0;
                s.slot_b = sb;
                s.arg1 = a1;
                let evs: &[u64] = &[0, 1, 4, 5, 0x2001, 0xffff];
                let e0 = rng.pick(evs);
                let e1 = rng.pick(evs);
                s.arg2 = e0 | (e1 << 16);
                s.aux = rng.pick(&[0, 1, 2]);
                s.flags = pick_ptr(&mut rng);
                s
            }
            16 => {
                // fstat
                let mut s = empty_step(OP_FSTAT);
                let (sa, a0) = pick_any_fd(&mut rng);
                s.slot_a = sa;
                s.arg0 = a0;
                s.flags = pick_ptr(&mut rng);
                s
            }
            17 => {
                // fstatfs
                let mut s = empty_step(OP_FSTATFS);
                let (sa, a0) = pick_any_fd(&mut rng);
                s.slot_a = sa;
                s.arg0 = a0;
                s.flags = pick_ptr(&mut rng);
                s
            }
            _ => {
                // lseek or getpeername
                let op = if rng.chance(1, 2) {
                    OP_LSEEK
                } else {
                    OP_GETPEERNAME
                };
                let mut s = empty_step(op);
                let (sa, a0) = pick_any_fd(&mut rng);
                s.slot_a = sa;
                s.arg0 = a0;
                s.arg1 = rng.pick(&[0, 1, (-1i64) as u64]);
                s.arg2 = rng.pick(&[0, 1, 2, 3, 4, 99]);
                s.flags = pick_ptr(&mut rng);
                s
            }
        };
        steps.push(step);
    }

    if wants_hang {
        // Append a deterministic blocking call on a fresh blocking pipe so 1 in `HANG_SHARE_DENOM`
        // seeds tests waiting forever on both real Linux and carrick.
        let r_slot = 14u8;
        let w_slot = 15u8;
        let mut mk = empty_step(OP_PIPE2);
        mk.arg0 = 0; // blocking
        mk.slot_out = r_slot;
        mk.slot_out2 = w_slot;
        steps.push(mk);
        match (seed / HANG_SHARE_DENOM) % 4 {
            0 => {
                // Blocking `read` on an empty pipe with an open write end.
                let mut rd = empty_step(OP_READ);
                rd.slot_a = r_slot;
                rd.arg1 = 16;
                steps.push(rd);
            }
            1 => {
                // Blocking `readv` on an empty pipe with an open write end.
                let mut rv = empty_step(OP_READV);
                rv.slot_a = r_slot;
                rv.arg1 = 8;
                rv.arg2 = 8;
                rv.aux = 2;
                steps.push(rv);
            }
            2 => {
                // Blocking `ppoll` (NULL timespec) on an empty pipe with an open write end.
                let mut pp = empty_step(OP_PPOLL);
                pp.slot_a = r_slot;
                pp.arg2 = 1; // POLLIN
                pp.aux = 1;
                pp.arg3 = 1; // blocking (no timeout)
                steps.push(pp);
            }
            _ => {
                // Blocking `write` on a full 4 KiB pipe with an open read end.
                let mut sz = empty_step(OP_FCNTL);
                sz.slot_a = w_slot;
                sz.arg1 = F_SETPIPE_SZ;
                sz.arg2 = 4096;
                steps.push(sz);
                let mut fill = empty_step(OP_WRITE);
                fill.slot_a = w_slot;
                fill.arg1 = 4096;
                fill.aux = 0x55;
                steps.push(fill);
                let mut wr = empty_step(OP_WRITE);
                wr.slot_a = w_slot;
                wr.arg1 = 16;
                wr.aux = 0xaa;
                steps.push(wr);
            }
        }
    }

    Sequence { steps }
}

/// Typed reason why comparison of a sequence stopped early on a host Linux before 7.0
/// (`docs/linux.md`: "A pipe after a `write` that failed with EFAULT").
/// Never returned on Linux 7.0 or later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoppedReason {
    /// `poll`/`ppoll` on a pipe after an EFAULT write (Linux 6.12 reports `POLLIN` on an empty
    /// pipe, or omits `POLLOUT` on a 1-page pipe whose single slot holds the empty EFAULT slot).
    Poll,
    /// `fcntl(F_SETPIPE_SZ)` to the pipe's current used pages returns `-EBUSY` on Linux 6.12
    /// because the empty EFAULT slot occupies an extra ring slot.
    SetPipeSz,
    /// `write` into a pipe after an EFAULT write returns `1` (on 4097 bytes) or `-EAGAIN`
    /// (on a 1-page pipe whose single slot holds the empty EFAULT slot) on Linux 6.12.
    Write,
}

/// Result of comparing one sequence between real Linux and carrick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompareResult {
    /// Every step matched and both outcomes are valid.
    Equal,
    /// Stopped comparing at the first step explained by a pre-7.0 Linux habit (`docs/linux.md`).
    /// Steps after `step` are NOT compared; the sequence is counted as "not compared to its end"
    /// by reason and never as `Equal`.
    StoppedEarly { step: usize, reason: StoppedReason },
    /// A real difference or invalid player outcome.
    Diff(DiffKind),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuleCounts {
    pub stopped_linux6_poll: u64,
    pub stopped_linux6_setpipe_sz: u64,
    pub stopped_linux6_write: u64,
    pub arm64_partial_write_before_hole_steps: u64,
    pub arm64_partial_write_before_hole_bytes: u64,
}

impl RuleCounts {
    pub fn record_stopped(&mut self, reason: StoppedReason) {
        match reason {
            StoppedReason::Poll => self.stopped_linux6_poll += 1,
            StoppedReason::SetPipeSz => self.stopped_linux6_setpipe_sz += 1,
            StoppedReason::Write => self.stopped_linux6_write += 1,
        }
    }

    pub fn total_stopped_early(&self) -> u64 {
        self.stopped_linux6_poll + self.stopped_linux6_setpipe_sz + self.stopped_linux6_write
    }
}

impl fmt::Display for RuleCounts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "not_compared_to_end={} (linux6_poll={}, linux6_setpipe_sz={}, linux6_write={}), Arm64PartialWriteBeforeHole={} ({} bytes)",
            self.total_stopped_early(),
            self.stopped_linux6_poll,
            self.stopped_linux6_setpipe_sz,
            self.stopped_linux6_write,
            self.arm64_partial_write_before_hole_steps,
            self.arm64_partial_write_before_hole_bytes,
        )
    }
}

/// Counts how many prefix bytes before an unmapped page `play.rs` actually omitted on `aarch64`
/// (`docs/linux.md`: "An answer whose end is in a bad address, on arm64"), by parsing
/// `half=omitted(<n>)` markers from the player's output. Returns `(steps, bytes)`.
pub fn count_arm64_omitted_half_bytes(stdout: &str) -> (u64, u64) {
    let mut steps = 0u64;
    let mut bytes = 0u64;
    for line in stdout.lines() {
        for tok in line.split_whitespace() {
            if let Some(rest) = tok.strip_prefix("half=omitted(")
                && let Some(num) = rest.strip_suffix(')')
                && let Ok(n) = num.parse::<u64>()
            {
                steps += 1;
                bytes += n;
            }
        }
    }
    (steps, bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OutcomeStatus {
    Exited(u8),
    Signalled(i32),
    DidNotEnd,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOutcome {
    pub status: OutcomeStatus,
    pub stdout: String,
}

impl fmt::Display for RunOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "status={:?}\n{}", self.status, self.stdout)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeResult {
    /// Two consecutive Linux runs produced the exact same outcome (including `DidNotEnd` at the same step).
    Ok(RunOutcome),
    /// Two consecutive Linux runs disagreed.
    NonDeterministic,
    /// Runner failed to start or inspect the native player (never disguised as `DidNotEnd`).
    Error(String),
}

/// Classifies a mismatch so shrinking preserves the SAME kind of difference on the SAME call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MismatchKind {
    ReturnVal,
    OutputBytes,
    Status,
    InvalidOutcome,
    Hang,
    CarrickError,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiffKind {
    pub op: Option<u8>,
    pub kind: MismatchKind,
}

fn parse_hex_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let raw = s.as_bytes();
    let hex = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut i = 0;
    while i < raw.len() {
        out.push((hex(raw[i])? << 4) | hex(raw[i + 1])?);
        i += 2;
    }
    Some(out)
}

/// Returns true when the host Linux kernel is older than 7.0 (e.g. 6.12).
/// On Linux 7.0+, the Linux 6.12 failed-write pipe rule must never apply.
pub fn host_linux_is_before_7() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(rel) = fs::read_to_string("/proc/sys/kernel/osrelease")
            && let Some(major) = rel.trim().split('.').next()
            && let Ok(v) = major.parse::<u32>()
        {
            return v < 7;
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Validates that a player outcome ended cleanly with one line per executed step:
/// - `Exited(0)` must have one line for every step in `seq`.
/// - `Exited(38)` (ENOSYS) must have `1..=seq.steps.len()` lines with `-38` on the last line.
/// - `DidNotEnd` must have `< seq.steps.len()` lines (blocked before finishing).
/// - Any other exit code or signal is invalid and must never count as agreement.
pub fn validate_outcome(seq: &Sequence, outcome: &RunOutcome) -> Result<(), String> {
    let lines: Vec<&str> = outcome.stdout.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let prefix = format!("{i}: ");
        if !line.starts_with(&prefix) {
            return Err(format!("line {i} missing prefix {prefix:?}: {line:?}"));
        }
    }
    match outcome.status {
        OutcomeStatus::Exited(0) => {
            if lines.len() != seq.steps.len() {
                return Err(format!(
                    "exited 0 with {} lines for {} steps",
                    lines.len(),
                    seq.steps.len()
                ));
            }
            Ok(())
        }
        OutcomeStatus::Exited(38) => {
            if lines.is_empty() || lines.len() > seq.steps.len() {
                return Err(format!(
                    "exited 38 (ENOSYS) with {} lines for {} steps",
                    lines.len(),
                    seq.steps.len()
                ));
            }
            let last_ret = lines
                .last()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("");
            if last_ret != "-38" {
                return Err(format!(
                    "exited 38 (ENOSYS) but last line returned {last_ret:?}"
                ));
            }
            Ok(())
        }
        OutcomeStatus::DidNotEnd => {
            if lines.len() >= seq.steps.len() {
                return Err(format!(
                    "DidNotEnd after {} lines for {} steps",
                    lines.len(),
                    seq.steps.len()
                ));
            }
            Ok(())
        }
        other @ (OutcomeStatus::Exited(_) | OutcomeStatus::Signalled(_)) => {
            Err(format!("unexpected player status {other:?}"))
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct TrackedPipe {
    bytes: usize,
    capacity_pages: usize,
    had_efault_write: bool,
}

impl Default for TrackedPipe {
    fn default() -> Self {
        TrackedPipe {
            bytes: 0,
            capacity_pages: 16,
            had_efault_write: false,
        }
    }
}

fn le_i32(b: &[u8]) -> i32 {
    (u32::from(b[0]) | (u32::from(b[1]) << 8) | (u32::from(b[2]) << 16) | (u32::from(b[3]) << 24))
        as i32
}

fn resolve_tracked_fd(slot: u8, raw: u64, slots: &[i32; SLOTS]) -> i32 {
    let fd = if (slot as usize) < SLOTS {
        slots[slot as usize]
    } else {
        raw as i32
    };
    if fd as u64 == TRACE_FD {
        (TRACE_FD + 1) as i32
    } else {
        fd
    }
}

/// Replays the agreed prefix `0..up_to` from the sequence and its trace lines to track slot->fd,
/// fd->pipe, byte count, capacity in pages, and whether an `-EFAULT` write happened on each pipe.
fn replay_pipe_state(
    seq: &Sequence,
    l_lines: &[&str],
    c_lines: &[&str],
    up_to: usize,
) -> (
    [i32; SLOTS],
    BTreeMap<i32, usize>,
    BTreeMap<usize, TrackedPipe>,
) {
    let mut slots = [-1i32; SLOTS];
    let mut fd_to_pipe: BTreeMap<i32, usize> = BTreeMap::new();
    let mut pipes: BTreeMap<usize, TrackedPipe> = BTreeMap::new();
    let mut next_pipe_id = 1usize;

    for j in 0..up_to {
        let Some(step) = seq.steps.get(j) else {
            break;
        };
        let l_line = l_lines.get(j).copied().unwrap_or("");
        let c_line = c_lines.get(j).copied().unwrap_or("");
        let l_ret = l_line
            .split_whitespace()
            .nth(1)
            .and_then(|t| t.parse::<i64>().ok());
        let c_ret = c_line
            .split_whitespace()
            .nth(1)
            .and_then(|t| t.parse::<i64>().ok());
        let Some(ret) = l_ret else {
            continue;
        };

        match step.op {
            OP_PIPE2 | OP_PIPE => {
                if ret == 0
                    && step.flags == PTR_VALID
                    && let Some(hex) = l_line
                        .split_whitespace()
                        .find_map(|t| t.strip_prefix("buf="))
                    && let Some(bytes) = parse_hex_bytes(hex)
                    && bytes.len() == 8
                {
                    let r_fd = le_i32(&bytes[0..4]);
                    let w_fd = le_i32(&bytes[4..8]);
                    let pid = next_pipe_id;
                    next_pipe_id += 1;
                    pipes.insert(pid, TrackedPipe::default());
                    fd_to_pipe.insert(r_fd, pid);
                    fd_to_pipe.insert(w_fd, pid);
                    if (step.slot_out as usize) < SLOTS {
                        slots[step.slot_out as usize] = r_fd;
                    }
                    if (step.slot_out2 as usize) < SLOTS {
                        slots[step.slot_out2 as usize] = w_fd;
                    }
                }
            }
            OP_DUP | OP_DUP2 | OP_DUP3 => {
                if ret >= 0 {
                    let src = resolve_tracked_fd(step.slot_a, step.arg0, &slots);
                    let dst = ret as i32;
                    if let Some(&pid) = fd_to_pipe.get(&src) {
                        fd_to_pipe.insert(dst, pid);
                    }
                    if (step.slot_out as usize) < SLOTS {
                        slots[step.slot_out as usize] = dst;
                    }
                }
            }
            OP_FCNTL => {
                if ret >= 0 && (step.arg1 == F_DUPFD || step.arg1 == F_DUPFD_CLOEXEC) {
                    let src = resolve_tracked_fd(step.slot_a, step.arg0, &slots);
                    let dst = ret as i32;
                    if let Some(&pid) = fd_to_pipe.get(&src) {
                        fd_to_pipe.insert(dst, pid);
                    }
                    if (step.slot_out as usize) < SLOTS {
                        slots[step.slot_out as usize] = dst;
                    }
                } else if step.arg1 == F_SETPIPE_SZ && ret > 0 && c_ret == Some(ret) {
                    let fd = resolve_tracked_fd(step.slot_a, step.arg0, &slots);
                    if let Some(&pid) = fd_to_pipe.get(&fd)
                        && let Some(p) = pipes.get_mut(&pid)
                    {
                        p.capacity_pages = ((ret as usize) / 4096).max(1);
                    }
                }
            }
            OP_CLOSE => {
                if ret == 0 {
                    let fd = resolve_tracked_fd(step.slot_a, step.arg0, &slots);
                    fd_to_pipe.remove(&fd);
                }
            }
            OP_CLOSE_RANGE => {
                if ret == 0 && step.arg2 == 0 {
                    let first = step.arg0;
                    let last = step.arg1;
                    fd_to_pipe.retain(|&fd, _| {
                        let u = fd as u64;
                        !(u >= first && u <= last)
                    });
                }
            }
            OP_WRITE | OP_WRITEV => {
                let fd = resolve_tracked_fd(step.slot_a, step.arg0, &slots);
                if let Some(&pid) = fd_to_pipe.get(&fd)
                    && let Some(p) = pipes.get_mut(&pid)
                {
                    if ret > 0 && c_ret == Some(ret) {
                        p.bytes = p.bytes.saturating_add(ret as usize);
                    } else if ret == -14 && c_ret == Some(-14) {
                        p.had_efault_write = true;
                    }
                }
            }
            OP_READ | OP_READV => {
                let fd = resolve_tracked_fd(step.slot_a, step.arg0, &slots);
                if let Some(&pid) = fd_to_pipe.get(&fd)
                    && let Some(p) = pipes.get_mut(&pid)
                {
                    let requested = if step.op == OP_READ {
                        (step.arg1 as usize).min(8192)
                    } else {
                        let l0 = if step.aux >= 1 {
                            (step.arg1 as usize).min(2048)
                        } else {
                            0
                        };
                        let l1 = if step.aux >= 2 {
                            (step.arg2 as usize).min(2048)
                        } else {
                            0
                        };
                        l0 + l1
                    };
                    if ret > 0 {
                        p.bytes = p.bytes.saturating_sub(ret as usize);
                        // If a read drained all real bytes and still had room, it also popped any
                        // trailing 0-byte EFAULT slot on Linux 6.12.
                        if p.bytes == 0 && (ret as usize) < requested {
                            p.had_efault_write = false;
                        }
                    } else if ret == -11 && c_ret == Some(-11) && p.bytes == 0 && requested > 0 {
                        // On Linux 6.12, `read` returning EAGAIN on an empty pipe pops the 0-byte
                        // EFAULT slot.
                        p.had_efault_write = false;
                    }
                }
            }
            _ => {}
        }
    }
    (slots, fd_to_pipe, pipes)
}

/// Checks if the FIRST differing step `step_idx` is strictly explained by the Linux 6.12
/// empty-slot-after-EFAULT-write habit (`docs/linux.md`: "A pipe after a `write` that failed
/// with EFAULT"). Never matches on Linux 7.0 or later.
fn match_linux6_stop_reason(
    seq: &Sequence,
    step_idx: usize,
    l_lines: &[&str],
    c_lines: &[&str],
    linux_is_before_7: bool,
) -> Option<StoppedReason> {
    if !linux_is_before_7 {
        return None;
    }
    let step = seq.steps.get(step_idx)?;
    let (l_line, c_line) = (l_lines.get(step_idx)?, c_lines.get(step_idx)?);
    let (slots, fd_to_pipe, pipes) = replay_pipe_state(seq, l_lines, c_lines, step_idx);

    match step.op {
        OP_POLL | OP_PPOLL if step.flags == PTR_VALID => {
            let mut l_tok = l_line.split_whitespace();
            let mut c_tok = c_line.split_whitespace();
            if l_tok.next() != c_tok.next() {
                return None;
            }
            let l_ret: i64 = l_tok.next()?.parse().ok()?;
            let c_ret: i64 = c_tok.next()?.parse().ok()?;
            let l_hex = l_tok.next()?.strip_prefix("buf=")?;
            let c_hex = c_tok.next()?.strip_prefix("buf=")?;
            let (lb, cb) = (parse_hex_bytes(l_hex)?, parse_hex_bytes(c_hex)?);
            if lb.len() != cb.len() || lb.len() != 16 {
                return None;
            }
            const POLLIN_RDNORM: u16 = 0x0001 | 0x0040;
            const POLLOUT_WRNORM: u16 = 0x0004 | 0x0100;
            let mut l_minus_c_ready = 0i64;
            for entry in 0..2 {
                let base = entry * 8;
                if lb[base..base + 6] != cb[base..base + 6] {
                    return None;
                }
                let l_rev = u16::from(lb[base + 6]) | (u16::from(lb[base + 7]) << 8);
                let c_rev = u16::from(cb[base + 6]) | (u16::from(cb[base + 7]) << 8);
                if l_rev != c_rev {
                    if wrong!(KnownRuleExcusesAnyPollDiff) {
                        if l_rev != 0 && c_rev == 0 {
                            l_minus_c_ready += 1;
                        }
                        continue;
                    }
                    let fd = le_i32(&lb[base..base + 4]);
                    let &pid = fd_to_pipe.get(&fd)?;
                    let pipe = pipes.get(&pid)?;
                    // Case 1: empty pipe after an EFAULT write -> Linux 6.12 has extra POLLIN/POLLRDNORM.
                    let extra_pollin = pipe.bytes == 0
                        && pipe.had_efault_write
                        && (l_rev & !POLLIN_RDNORM) == (c_rev & !POLLIN_RDNORM)
                        && (c_rev & POLLIN_RDNORM) == 0
                        && (l_rev & POLLIN_RDNORM) != 0;
                    // Case 2: pipe with only 1 free page left after an EFAULT write -> Linux 6.12 omits POLLOUT/POLLWRNORM.
                    let missing_pollout = pipe.had_efault_write
                        && pipe.bytes.div_ceil(4096) + 1 >= pipe.capacity_pages
                        && (l_rev & !POLLOUT_WRNORM) == (c_rev & !POLLOUT_WRNORM)
                        && (l_rev & POLLOUT_WRNORM) == 0
                        && (c_rev & POLLOUT_WRNORM) != 0;
                    if !extra_pollin && !missing_pollout {
                        return None;
                    }
                    if l_rev != 0 && c_rev == 0 {
                        l_minus_c_ready += 1;
                    } else if l_rev == 0 && c_rev != 0 {
                        l_minus_c_ready -= 1;
                    }
                }
            }
            (l_ret == c_ret + l_minus_c_ready).then_some(StoppedReason::Poll)
        }
        OP_FCNTL if step.arg1 == F_SETPIPE_SZ => {
            let l_ret: i64 = l_line.split_whitespace().nth(1)?.parse().ok()?;
            let c_ret: i64 = c_line.split_whitespace().nth(1)?.parse().ok()?;
            let fd = resolve_tracked_fd(step.slot_a, step.arg0, &slots);
            let &pid = fd_to_pipe.get(&fd)?;
            let pipe = pipes.get(&pid)?;
            let fits_in_carrick = c_ret > 0 && c_ret % 4096 == 0 && pipe.bytes <= c_ret as usize;
            (pipe.had_efault_write && l_ret == -16 && fits_in_carrick)
                .then_some(StoppedReason::SetPipeSz)
        }
        OP_WRITE | OP_WRITEV => {
            let l_ret: i64 = l_line.split_whitespace().nth(1)?.parse().ok()?;
            let c_ret: i64 = c_line.split_whitespace().nth(1)?.parse().ok()?;
            let fd = resolve_tracked_fd(step.slot_a, step.arg0, &slots);
            let &pid = fd_to_pipe.get(&fd)?;
            let pipe = pipes.get(&pid)?;
            if !pipe.had_efault_write {
                return None;
            }
            let partial_4097 = step.op == OP_WRITE
                && step.arg1 == 4097
                && pipe.bytes == 0
                && l_ret == 1
                && matches!(c_ret, 4096 | -14);
            let one_page_short = l_ret > 0
                && c_ret == l_ret + 4096
                && pipe.bytes + c_ret as usize >= pipe.capacity_pages * 4096;
            let full_by_efault_slot = pipe.bytes.div_ceil(4096) + 1 >= pipe.capacity_pages
                && l_ret == -11
                && (c_ret > 0 || c_ret == -14);
            (partial_4097 || one_page_short || full_by_efault_slot).then_some(StoppedReason::Write)
        }
        _ => None,
    }
}

/// Compares Linux and carrick outcomes using the host's Linux version.
pub fn compare_outcomes(
    seq: &Sequence,
    linux: &RunOutcome,
    carrick: &Result<RunOutcome, String>,
    rules: &mut RuleCounts,
) -> CompareResult {
    compare_outcomes_for_linux(seq, linux, carrick, rules, host_linux_is_before_7())
}

/// Compares Linux and carrick outcomes with an explicit `linux_is_before_7` flag (for unit tests).
///
/// On Linux < 7.0, stops at the FIRST step strictly explained by the pre-7.0 empty-slot habit
/// (`docs/linux.md`) and returns [`CompareResult::StoppedEarly`] without comparing later steps.
/// On Linux 7.0+, nothing is ever stopped early or excused.
pub fn compare_outcomes_for_linux(
    seq: &Sequence,
    linux: &RunOutcome,
    carrick: &Result<RunOutcome, String>,
    rules: &mut RuleCounts,
    linux_is_before_7: bool,
) -> CompareResult {
    let Ok(c) = carrick else {
        return CompareResult::Diff(DiffKind {
            op: None,
            kind: MismatchKind::CarrickError,
        });
    };
    if !wrong!(InvalidOutcomeCountsAsEqual)
        && (validate_outcome(seq, linux).is_err() || validate_outcome(seq, c).is_err())
    {
        return CompareResult::Diff(DiffKind {
            op: None,
            kind: MismatchKind::InvalidOutcome,
        });
    }
    if *c == *linux {
        return CompareResult::Equal;
    }
    let l_lines: Vec<&str> = linux.stdout.lines().collect();
    let c_lines: Vec<&str> = c.stdout.lines().collect();
    let max = l_lines.len().max(c_lines.len());
    for i in 0..max {
        let l = l_lines.get(i).copied().unwrap_or("");
        let r = c_lines.get(i).copied().unwrap_or("");
        if l != r {
            if let Some(reason) =
                match_linux6_stop_reason(seq, i, &l_lines, &c_lines, linux_is_before_7)
            {
                if wrong!(StoppedEarlyCountsAsEqual) {
                    return CompareResult::Equal;
                }
                rules.record_stopped(reason);
                return CompareResult::StoppedEarly { step: i, reason };
            }
            let op = seq.steps.get(i).map(|s| s.op);
            let l_ret = l.split_whitespace().nth(1);
            let r_ret = r.split_whitespace().nth(1);
            let kind = if l_ret != r_ret {
                MismatchKind::ReturnVal
            } else {
                MismatchKind::OutputBytes
            };
            return CompareResult::Diff(DiffKind { op, kind });
        }
    }
    if linux.status != c.status {
        let kind =
            if linux.status == OutcomeStatus::DidNotEnd || c.status == OutcomeStatus::DidNotEnd {
                MismatchKind::Hang
            } else {
                MismatchKind::Status
            };
        return CompareResult::Diff(DiffKind { op: None, kind });
    }
    CompareResult::Equal
}

/// Convenience wrapper returning `Some(DiffKind)` only on a real difference.
pub fn classify_diff(
    seq: &Sequence,
    linux: &RunOutcome,
    carrick: &Result<RunOutcome, String>,
    rules: &mut RuleCounts,
) -> Option<DiffKind> {
    match compare_outcomes(seq, linux, carrick, rules) {
        CompareResult::Diff(kind) => Some(kind),
        CompareResult::Equal | CompareResult::StoppedEarly { .. } => None,
    }
}

/// The program that makes the calls of a sequence.
#[cfg(target_os = "linux")]
pub const PLAY: Spec = Spec {
    name: "play",
    kind: ProgramKind::Linux,
};
#[cfg(target_os = "linux")]
pub struct PlayRunner {
    arch: TargetArch,
    image: carrick_linux::Image,
    machine: Option<Machine>,
    kernel: Vec<u8>,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct OsRlimit {
    rlim_cur: u64,
    rlim_max: u64,
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn getrlimit(resource: i32, rlim: *mut OsRlimit) -> i32;
    fn setrlimit(resource: i32, rlim: *const OsRlimit) -> i32;
}

/// A pipe of a process, as `/proc` calls it. Both of its ends have the same name.
#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
pub struct PipeName(PathBuf);
#[cfg(target_os = "linux")]
impl PipeName {
    /// # Errors
    /// If `/proc` isn't there.
    pub fn of(end: &impl AsRawFd) -> std::io::Result<PipeName> {
        fs::read_link(format!("/proc/self/fd/{}", end.as_raw_fd())).map(PipeName)
    }
    /// Is it still what this process reads its input from?
    fn is_the_input_of(&self, pid: u32) -> bool {
        fs::read_link(format!("/proc/{pid}/fd/0")).is_ok_and(|its| its == self.0)
    }
}

/// Returns true when the native Linux `play` process (`pid`) is sleeping in a blocking
/// internal pipe/poll syscall with 1 thread and 0 children, so nobody can ever wake it.
///
/// **Whoever still has its `input` open reads that, and it does end.** We have let go of the other end, but another thread of ours may start a
/// program just then. That has a copy of our end, until it becomes the program. `play` closes its input before the first step.
#[cfg(target_os = "linux")]
pub fn linux_pid_is_blocked_forever(pid: u32, input: &PipeName) -> bool {
    if input.is_the_input_of(pid) && !wrong!(TheInputNeverEnds) {
        return false;
    }
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some((_, after_comm)) = stat.rsplit_once(')') else {
        return false;
    };
    let mut fields = after_comm.split_whitespace();
    let Some(state) = fields.next() else {
        return false;
    };
    if state != "S" {
        return false;
    }
    // Field 20 in `/proc/<pid>/stat` is `num_threads` (17 fields after `state` = field 3).
    let Some(num_threads) = fields.nth(16) else {
        return false;
    };
    if num_threads != "1" {
        return false;
    }
    // Must have no child processes that could hold or signal a pipe.
    if let Ok(children) = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        && !children.trim().is_empty()
    {
        return false;
    }
    let Ok(syscall) = fs::read_to_string(format!("/proc/{pid}/syscall")) else {
        return false;
    };
    let mut parts = syscall.split_whitespace();
    let Ok(nr) = parts.next().unwrap_or("").parse::<i64>() else {
        return false;
    };
    let arg0 = parts
        .next()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0);
    #[cfg(target_arch = "x86_64")]
    {
        const SYS_READ: i64 = 0;
        const SYS_WRITE: i64 = 1;
        const SYS_POLL: i64 = 7;
        const SYS_READV: i64 = 19;
        const SYS_WRITEV: i64 = 20;
        const SYS_PPOLL: i64 = 271;
        match nr {
            SYS_POLL | SYS_PPOLL => true,
            // Its input is closed, so fd 0 can only be a pipe of a step.
            SYS_READ | SYS_WRITE | SYS_READV | SYS_WRITEV => arg0 != TRACE_FD,
            _ => false,
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        const SYS_READ: i64 = 63;
        const SYS_WRITE: i64 = 64;
        const SYS_READV: i64 = 65;
        const SYS_WRITEV: i64 = 66;
        const SYS_PPOLL: i64 = 73;
        match nr {
            SYS_PPOLL => true,
            SYS_READ | SYS_WRITE | SYS_READV | SYS_WRITEV => arg0 != TRACE_FD,
            _ => false,
        }
    }
}

/// Returns true when every CPU in carrick has entered `Event::Idle` (after the kernel's own
/// idle check ran), no counters moved across the observation, and only `NextCommand` is open
/// (`Request - Reply == 1`, meaning zero host I/O requests are in flight).
#[cfg(target_os = "linux")]
fn carrick_is_idle_forever(machine: &Machine) -> bool {
    let c1 = machine.counts();
    let trace = machine.trace();
    if trace.is_empty() {
        return false;
    }
    let all_idle = trace
        .iter()
        .all(|cpu| cpu.last().is_some_and(|e| e.event == Event::Idle));
    if !all_idle {
        return false;
    }
    let c2 = machine.counts();
    if c1 != c2 {
        return false;
    }
    let open = c2[Count::Request as usize].saturating_sub(c2[Count::Reply as usize]);
    open == 1
}

#[cfg(target_os = "linux")]
impl PlayRunner {
    pub fn new(kernel: Vec<u8>) -> Result<PlayRunner, String> {
        let mut runner = Self::without_machine(kernel)?;
        runner.ensure_machine()?;
        Ok(runner)
    }

    pub fn with_machine(machine: Machine, kernel: Vec<u8>) -> Result<PlayRunner, String> {
        let mut runner = Self::without_machine(kernel)?;
        runner.machine = Some(machine);
        Ok(runner)
    }

    fn without_machine(kernel: Vec<u8>) -> Result<PlayRunner, String> {
        let arch = TargetArch::host().ok_or_else(|| "unsupported host arch".to_owned())?;
        // Without real Linux there is nothing to compare with.
        programs::starts_here(&PLAY, arch).map_err(|why| why.to_string())?;
        let elf_bytes = programs::committed_bytes(&PLAY, arch)
            .map_err(|e| format!("read committed play binary: {e}"))?;

        let image = image_of(vec![runs("play", elf_bytes)]);
        Ok(PlayRunner {
            arch,
            image,
            machine: None,
            kernel,
        })
    }

    pub fn arch(&self) -> TargetArch {
        self.arch
    }

    fn ensure_machine(&mut self) -> Result<&Machine, String> {
        if self.machine.is_none() {
            let sys = System::from_kernel_file(self.kernel.clone());
            let m = Machine::builder(sys)
                .cpus(1)
                .memory(64 << 20)
                .start(Duration::from_secs(30))
                .map_err(|e| format!("start carrick machine: {e:?}"))?;
            self.machine = Some(watched(m));
        }
        Ok(self.machine.as_ref().expect("machine started"))
    }

    fn run_native_once(&self, input: &[u8]) -> Result<RunOutcome, String> {
        const RLIMIT_NOFILE: i32 = 7;
        let cmd = programs::starts_here(&PLAY, self.arch);
        let mut cmd = cmd.map_err(|why| why.to_string())?;
        cmd.stdin(OsStdio::piped())
            .stdout(OsStdio::piped())
            .stderr(OsStdio::null());
        // SAFETY: `getrlimit`/`setrlimit` are async-signal-safe and run in the child before exec.
        unsafe {
            cmd.pre_exec(|| {
                let mut rlim = OsRlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if getrlimit(RLIMIT_NOFILE, &raw mut rlim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if rlim.rlim_max < FIXED_NOFILE {
                    return Err(std::io::Error::other(format!(
                        "RLIMIT_NOFILE hard limit ({}) is below {FIXED_NOFILE}",
                        rlim.rlim_max
                    )));
                }
                rlim.rlim_cur = FIXED_NOFILE;
                if setrlimit(RLIMIT_NOFILE, &raw const rlim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn native play failed: {e}"))?;
        let pid = child.id();

        let mut stdin =
            (child.stdin.take()).ok_or_else(|| "native play stdin missing".to_owned())?;
        let its_input = PipeName::of(&stdin).map_err(|e| format!("which pipe it reads: {e}"))?;
        let _ = stdin.write_all(input);
        drop(stdin);
        let mut stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| "native play stdout missing".to_owned())?;
        let reader = thread::spawn(move || -> Result<Vec<u8>, String> {
            let mut buf = Vec::new();
            stdout_pipe
                .read_to_end(&mut buf)
                .map_err(|e| format!("read native play stdout: {e}"))?;
            Ok(buf)
        });

        let safety_deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(st) = child
                .try_wait()
                .map_err(|e| format!("try_wait native play: {e}"))?
            {
                let stdout_bytes = reader
                    .join()
                    .map_err(|_| "native stdout reader panicked".to_owned())??;
                let status = if let Some(sig) = st.signal() {
                    OutcomeStatus::Signalled(sig)
                } else {
                    OutcomeStatus::Exited(st.code().unwrap_or(1) as u8)
                };
                return Ok(RunOutcome {
                    status,
                    stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                });
            }
            if linux_pid_is_blocked_forever(pid, &its_input) {
                let _ = child.kill();
                let _ = child.wait();
                let stdout_bytes = reader
                    .join()
                    .map_err(|_| "native stdout reader panicked".to_owned())??;
                return Ok(RunOutcome {
                    status: OutcomeStatus::DidNotEnd,
                    stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                });
            }
            if Instant::now() >= safety_deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err("native play neither exited nor blocked within 30s".to_owned());
            }
            thread::yield_now();
        }
    }

    /// Runs the sequence twice on native Linux. Even if both runs hang (`DidNotEnd`) at the same
    /// step, that is a deterministic answer and is returned as `NativeResult::Ok` to compare with carrick.
    pub fn run_native_checked(&self, seq: &Sequence) -> NativeResult {
        let input = seq.encode();
        let first = match self.run_native_once(&input) {
            Ok(o) => o,
            Err(e) => return NativeResult::Error(e),
        };
        let second = match self.run_native_once(&input) {
            Ok(o) => o,
            Err(e) => return NativeResult::Error(e),
        };
        if first != second {
            return NativeResult::NonDeterministic;
        }
        NativeResult::Ok(first)
    }

    /// Runs the sequence on carrick, detecting waiting forever via the kernel's own idle check
    /// (`Event::Idle` on all CPUs with `Request - Reply == 1`) rather than by the clock.
    pub fn run_carrick(&mut self, seq: &Sequence) -> Result<RunOutcome, String> {
        let input = seq.encode();
        let mut spec = launch_play_image(self.image.clone());
        spec.stdin = Stdin::Bytes(input);
        spec.stdout = Stdio::Piped;
        spec.stderr = Stdio::Null;

        let machine = self.ensure_machine()?;
        let mut running = match machine.run(spec) {
            Ok(r) => r,
            Err(e) => {
                self.machine = None;
                return Err(format!("carrick run failed: {e:?}"));
            }
        };
        if let Err(e) = running.loaded() {
            self.machine = None;
            return Err(format!("carrick loaded failed: {e:?}"));
        }
        let mut stdout_pipe = running.take_stdout().expect("stdout piped");
        let reader = thread::spawn(move || -> Result<Vec<u8>, String> {
            let mut buf = Vec::new();
            stdout_pipe
                .read_to_end(&mut buf)
                .map_err(|e| format!("read carrick play stdout: {e}"))?;
            Ok(buf)
        });
        let running = Arc::new(running);
        let waiter_running = Arc::clone(&running);
        let (end_tx, end_rx) = mpsc::channel();
        let waiter = thread::spawn(move || {
            let _ = end_tx.send(waiter_running.wait());
        });

        let safety_deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match end_rx.try_recv() {
                Ok(Ok(end)) => {
                    let _ = waiter.join();
                    let stdout_bytes = reader
                        .join()
                        .map_err(|_| "carrick stdout reader panicked".to_owned())??;
                    return Ok(RunOutcome {
                        status: end_to_outcome_status(end),
                        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                    });
                }
                Ok(Err(e)) => {
                    let _ = waiter.join();
                    let _ = reader.join();
                    self.machine = None;
                    return Err(format!("carrick wait failed: {e:?}"));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    let _ = waiter.join();
                    let _ = reader.join();
                    self.machine = None;
                    return Err("carrick waiter thread disconnected".to_owned());
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }

            if carrick_is_idle_forever(self.machine.as_ref().expect("machine live")) {
                match end_rx.try_recv() {
                    Ok(Ok(end)) => {
                        let _ = waiter.join();
                        let stdout_bytes = reader
                            .join()
                            .map_err(|_| "carrick stdout reader panicked".to_owned())??;
                        return Ok(RunOutcome {
                            status: end_to_outcome_status(end),
                            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                        });
                    }
                    Ok(Err(e)) => {
                        let _ = waiter.join();
                        let _ = reader.join();
                        self.machine = None;
                        return Err(format!("carrick wait failed: {e:?}"));
                    }
                    Err(mpsc::TryRecvError::Disconnected) => {
                        let _ = waiter.join();
                        let _ = reader.join();
                        self.machine = None;
                        return Err("carrick waiter thread disconnected".to_owned());
                    }
                    Err(mpsc::TryRecvError::Empty) => {
                        let killed = running.kill(ANSWERS.time());
                        // Or whoever waits for the program would never hear anything.
                        if killed.is_err()
                            && let Some(m) = &self.machine
                        {
                            let _ = m.give_up(ANSWERS.time());
                        }
                        let res = end_rx
                            .recv()
                            .map_err(|_| "carrick waiter disconnected after kill".to_owned())?;
                        let _ = waiter.join();
                        let stdout_bytes = reader
                            .join()
                            .map_err(|_| "carrick stdout reader panicked".to_owned())??;
                        let status = match res {
                            Ok(end) if end.how == How::Exited => end_to_outcome_status(end),
                            Ok(_) => OutcomeStatus::DidNotEnd,
                            Err(e) => {
                                self.machine = None;
                                return Err(format!("carrick wait after kill failed: {e:?}"));
                            }
                        };
                        return Ok(RunOutcome {
                            status,
                            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                        });
                    }
                }
            }

            if Instant::now() >= safety_deadline {
                if let Some(m) = self.machine.take() {
                    let _ = m.give_up(ANSWERS.time());
                }
                let _ = waiter.join();
                let _ = reader.join();
                return Err("carrick play neither exited nor went idle within 30s".to_owned());
            }
            thread::yield_now();
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for PlayRunner {
    fn drop(&mut self) {
        if let Some(m) = self.machine.take() {
            let _ = m.shutdown(Duration::from_secs(2), ANSWERS.time());
        }
    }
}

#[cfg(target_os = "linux")]
fn launch_play_image(image: carrick_linux::Image) -> carrick::LaunchSpec {
    let args = [std::ffi::CString::new("/play").expect("cstr")];
    crate::run::by_its_name(carrick_linux::Features::default(), image, &args, &[])
}

#[cfg(target_os = "linux")]
fn end_to_outcome_status(end: End) -> OutcomeStatus {
    match end.how {
        How::Exited => OutcomeStatus::Exited(end.code as u8),
        How::Killed => OutcomeStatus::Signalled(end.code as i32),
        How::Faulted => OutcomeStatus::Signalled(11),
        How::OutOfMemory => OutcomeStatus::Signalled(9),
    }
}

#[derive(Clone, Debug)]
pub struct Mismatch {
    pub seed: u64,
    pub original_len: usize,
    pub diff_kind: DiffKind,
    pub minimized: Sequence,
    pub linux: RunOutcome,
    pub carrick: Result<RunOutcome, String>,
}

impl Mismatch {
    /// As it was found, with every step.
    pub fn whole(
        seed: u64,
        seq: &Sequence,
        diff_kind: DiffKind,
        linux: RunOutcome,
        carrick: Result<RunOutcome, String>,
    ) -> Mismatch {
        Mismatch {
            seed,
            original_len: seq.steps.len(),
            diff_kind,
            minimized: seq.clone(),
            linux,
            carrick,
        }
    }
    /// Carrick gave no answer at all: its kernel has stopped, or it didn't go on. Everything else is only another answer than Linux's.
    pub fn is_a_stop(&self) -> bool {
        self.diff_kind.kind == MismatchKind::CarrickError
    }
}

/// Who reads what the tool writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reader {
    /// The log is public, as GitHub's are.
    Anybody,
    /// It runs on a machine of our own.
    Us,
}
/// What the log says of a find. `seed` is what it calls that, and `run` is the number of GitHub's run.
///
/// A sequence that stops the kernel is a recipe, and so are its seed and the kernel's last words. If anybody can read the log, it has
/// none of them.
pub fn log_of(found: &Mismatch, seed: &str, reader: Reader, run: Option<&str>) -> String {
    let is_secret = found.is_a_stop() && reader == Reader::Anybody;
    if !is_secret || wrong!(EverybodyReadsOfAStop) {
        return format_diff(found, seed);
    }
    let run = run.map(|run| format!(" (run {run})")).unwrap_or_default();
    format!("the kernel stopped, look on our own machine{run}\n")
}

#[cfg(target_os = "linux")]
pub fn check_sequence(
    runner: &mut PlayRunner,
    seq: &Sequence,
) -> Option<(DiffKind, RunOutcome, Result<RunOutcome, String>)> {
    let NativeResult::Ok(linux) = runner.run_native_checked(seq) else {
        return None;
    };
    let carrick = runner.run_carrick(seq);
    let mut ignored = RuleCounts::default();
    let kind = classify_diff(seq, &linux, &carrick, &mut ignored)?;
    Some((kind, linux, carrick))
}

/// The shortest sequence that still shows the same kind of difference. If carrick's kernel stops on the way, although that isn't what is looked
/// for, that is a find of its own, and the error has it.
#[cfg(target_os = "linux")]
pub fn shrink(
    runner: &mut PlayRunner,
    seed: u64,
    seq: &Sequence,
    target_kind: DiffKind,
    initial_linux: RunOutcome,
    initial_carrick: Result<RunOutcome, String>,
) -> Result<Mismatch, Box<Mismatch>> {
    let original_len = seq.steps.len();
    let mut best = seq.clone();
    let mut best_linux = initial_linux;
    let mut best_carrick = initial_carrick;

    // 1. ddmin chunk deletion preserving `target_kind`
    let mut n = 2usize;
    while best.steps.len() >= 2 && n <= best.steps.len() {
        let chunk = best.steps.len().div_ceil(n);
        let mut removed = false;
        let mut i = 0;
        while i < best.steps.len() {
            let end = (i + chunk).min(best.steps.len());
            let mut cand = Vec::with_capacity(best.steps.len() - (end - i));
            cand.extend_from_slice(&best.steps[..i]);
            cand.extend_from_slice(&best.steps[end..]);
            if !cand.is_empty() {
                let cseq = Sequence { steps: cand };
                if let Some((l, c)) = same_or_stop(runner, seed, &cseq, target_kind)? {
                    best = cseq;
                    best_linux = l;
                    best_carrick = c;
                    n = (n - 1).max(2);
                    removed = true;
                    break;
                }
            }
            i = end;
        }
        if !removed {
            if n >= best.steps.len() {
                break;
            }
            n = (n * 2).min(best.steps.len());
        }
    }

    // 2. Single-step removal to fixed point preserving `target_kind`
    loop {
        let mut changed = false;
        let mut idx = 0;
        while idx < best.steps.len() {
            if best.steps.len() <= 1 {
                break;
            }
            let mut cand = best.steps.clone();
            cand.remove(idx);
            let cseq = Sequence { steps: cand };
            if let Some((l, c)) = same_or_stop(runner, seed, &cseq, target_kind)? {
                best = cseq;
                best_linux = l;
                best_carrick = c;
                changed = true;
            } else {
                idx += 1;
            }
        }
        if !changed {
            break;
        }
    }

    Ok(Mismatch {
        seed,
        original_len,
        diff_kind: target_kind,
        minimized: best,
        linux: best_linux,
        carrick: best_carrick,
    })
}
/// What Linux says, and what carrick says, or why it says nothing.
#[cfg(target_os = "linux")]
type Both = (RunOutcome, Result<RunOutcome, String>);
/// What both say if they still differ in the same way. The error is a stop that nobody was looking for.
#[cfg(target_os = "linux")]
fn same_or_stop(
    runner: &mut PlayRunner,
    seed: u64,
    seq: &Sequence,
    target_kind: DiffKind,
) -> Result<Option<Both>, Box<Mismatch>> {
    let Some((kind, linux, carrick)) = check_sequence(runner, seq) else {
        return Ok(None);
    };
    if kind == target_kind {
        return Ok(Some((linux, carrick)));
    }
    let found = Mismatch::whole(seed, seq, kind, linux, carrick);
    if found.is_a_stop() {
        return Err(Box::new(found));
    }
    Ok(None)
}

/// `seed` is what the reader may know of it.
pub fn format_diff(m: &Mismatch, seed: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "=== MISMATCH seed={seed} kind={:?} (shrunk {} -> {} steps) ===\n",
        m.diff_kind,
        m.original_len,
        m.minimized.steps.len()
    ));
    out.push_str(&m.minimized.format_human());
    out.push_str(&format!("Linux status:   {:?}\n", m.linux.status));
    match &m.carrick {
        Ok(c) => {
            out.push_str(&format!("Carrick status: {:?}\n", c.status));
            let l_lines: Vec<&str> = m.linux.stdout.lines().collect();
            let c_lines: Vec<&str> = c.stdout.lines().collect();
            let max = l_lines.len().max(c_lines.len());
            for i in 0..max {
                let l = l_lines.get(i).copied().unwrap_or("<eof>");
                let r = c_lines.get(i).copied().unwrap_or("<eof>");
                if l != r {
                    out.push_str(&format!(
                        "  diff line {i}:\n    linux:   {l}\n    carrick: {r}\n"
                    ));
                }
            }
        }
        Err(e) => {
            out.push_str(&format!("Carrick error:  {e}\n"));
        }
    }
    out
}

//! Every kind of instruction on the engine and on this host's own CPU. Both start with the same registers and the same
//! memory, at the same addresses, and must end alike: with the same numbers, or with the same fault. There are two such tests.
//!
//! - **Every size, and every place.** A prefix can change the size of the operand (`66`), of the address (`67`), or of both.
//!   Others add FS or GS, a lock, or R8 to R15, and some do nothing. The operand may lie at an odd address, across two pages,
//!   and where a page is missing or can't be written. The x87 may have exceptions that wait.
//! - **Hard numbers,** for SSE and AVX: infinite, too small to be normal, or none at all. And the program may want a trap
//!   for some of what goes wrong with them.
//!
//! **What they leave out:**
//!
//! - What ends a block, but for the branches that ask for a flag or for RCX, and what saves or loads the x87's state. So:
//!   jumps, calls, returns, interrupts, segment registers, and all that only a kernel may run.
//! - What the engine refuses. It says `#UD`, and the host isn't asked. `softcpu_level0` has the list.
//! - AVX with an operand in memory. `softcpu_level0` compares that.
//! - Code that lies across two pages, or on one that is missing.
//! - More than three rounds of a string instruction, and an alignment check (`EFLAGS.AC`).
//! - Flags that the manual leaves undefined ([`defined`]), and which byte of a long operand a page fault names.
//! - What this CPU does otherwise than Intel's manual says ([`comparable`]), and two flags of MXCSR after a trap (#4593).
//! - An address that is canonical only after FS or GS is added. The manual allows it, and AMD's CPUs give `#GP`.
//! - The flags after a fault in the middle of `REPE CMPS` and its like. The manual has those from before the instruction,
//!   and so does the engine. AMD's CPUs give those of the last comparison.
//!
//! **Two CPUs may differ,** and both be right. Volume 3A leaves open which of two faults comes first (7.9). So there are two
//! answers to [`number_came_first`] and to [`top_came_first`]. A third test makes the answer that this CPU doesn't give.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use carrick_machine::GuestRam;
use carrick_soft_x86::{
    CflowKind, ExtentRecord, ExtentTable, FrameGpa, InsnClass, LinearPlacement, OwnerGeneration,
    RootGpa, SensitiveOp, SoftCpu, SoftCpuExit, SoftMmuMemory, SoftVcpuSeat, X86ExceptionVector,
    classify, reg,
};
use carrick_wire::{Cursor, Gpa, Racy, bytes_of};
use iced_x86::{
    CodeSize, Decoder, DecoderOptions, EncodingKind, Instruction, InstructionInfoFactory, Mnemonic,
    OpAccess, OpKind, Register, RflagsBits, UsedMemory,
};
use std::{
    arch::asm,
    collections::BTreeMap,
    fmt::Write as _,
    mem::offset_of,
    ptr::NonNull,
    sync::{Mutex, MutexGuard, PoisonError},
};

/// Both have the same 8 MiB here: first the code, and data in the last 2. An address of 32 bits reaches it.
const BASE: u64 = 0x5000_0000;
const BIG_PAGE: u64 = 2 << 20;
const DATA: u64 = BASE + 3 * BIG_PAGE + PAGE;
const DATA_LEN: usize = 0x1_0000;
/// Where the operand lies in it.
const OPERAND: usize = 0x2000;
/// Behind the data there is no page. In front of it is one that nobody may write.
const HOLE: u64 = DATA + DATA_LEN as u64;
const FIXED: u64 = DATA - PAGE;
const PAGE: u64 = 0x1000;
/// The same as a whole address, for the forms that have one in them.
const ABSOLUTE: u64 = DATA + OPERAND as u64;
/// What the host's CPU needs besides: see [`Native`].
const NATIVE: u64 = DATA + 0x2_0000;
const WINDOW: usize = 4 * BIG_PAGE as usize;
/// Each case has its own place in the code, so nothing that has run is ever changed.
const SLOT: u64 = 48;

/// Registers and memory, before and after.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Regs {
    gpr: [u64; 16],
    flags: u64,
    /// Where FS and GS begin.
    fs: u64,
    gs: u64,
    unused: u64,
    /// As `FXSAVE64` writes it.
    fp: [u8; 512],
    /// The upper halves of YMM0 to YMM15.
    high: [u8; 256],
}
/// Lies at [`NATIVE`], where the assembler finds it by its number.
#[repr(C, align(64))]
struct Native {
    regs: Regs,
    host_fp: [u8; 512],
    host: [u64; 5],
    entry: u64,
    back: u64,
    /// A signal came, and this was why.
    fault: Option<Fault>,
}

/// Why an instruction ended before it was done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fault {
    vector: u8,
    error: u64,
    /// The address that it wanted, if that's what was wrong.
    cr2: Option<u64>,
    /// Behind the instruction or in front of it.
    rip: u64,
}

const fn at(offset: usize) -> u64 {
    NATIVE + offset as u64
}
const GPR: u64 = at(offset_of!(Native, regs) + offset_of!(Regs, gpr));
const FLAGS: u64 = at(offset_of!(Native, regs) + offset_of!(Regs, flags));
const FS: u64 = at(offset_of!(Native, regs) + offset_of!(Regs, fs));
const GS: u64 = at(offset_of!(Native, regs) + offset_of!(Regs, gs));
const FP: u64 = at(offset_of!(Native, regs) + offset_of!(Regs, fp));
const HIGH: u64 = at(offset_of!(Native, regs) + offset_of!(Regs, high));
const HOST_FP: u64 = at(offset_of!(Native, host_fp));
const HOST: u64 = at(offset_of!(Native, host));
const ENTRY: u64 = at(offset_of!(Native, entry));
const BACK: u64 = at(offset_of!(Native, back));

/// There is one window in this process, so the tests take turns.
static ONE: Mutex<()> = Mutex::new(());

/// This host's CPU, with the window at the same place as the guest has it.
struct Host {
    window: Racy<'static>,
    _one: MutexGuard<'static, ()>,
}
impl Drop for Host {
    fn drop(&mut self) {
        // SAFETY: `new` has mapped it, and whoever has a part of it has borrowed this.
        unsafe { libc::munmap(BASE as *mut _, WINDOW) };
    }
}
impl Host {
    fn new() -> Host {
        let one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: nothing else is mapped there, or this fails.
        let window = unsafe {
            libc::mmap(
                BASE as *mut _,
                WINDOW,
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        assert_eq!(window as u64, BASE, "somebody else has this address");
        // SAFETY: it only asks.
        let more = unsafe { libc::getauxval(libc::AT_HWCAP2) };
        assert!(more & 2 != 0, "this host's kernel doesn't allow WRFSBASE");
        // SAFETY: `arrived` fits these flags, and it leaves every signal alone that isn't from the window.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = arrived as *const () as usize;
            action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            for signal in [libc::SIGFPE, libc::SIGSEGV, libc::SIGBUS, libc::SIGILL] {
                let set = libc::sigaction(signal, &action, std::ptr::null_mut());
                assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
            }
        }
        Host {
            // SAFETY: it stays mapped until `drop`, `at` lends no part for longer, and nobody has a reference to it.
            window: unsafe { Racy::new(NonNull::new(window.cast()).unwrap(), WINDOW) },
            _one: one,
        }
    }
    /// From here on, two pages are as the guest has them: one is gone, and one stays as it is.
    fn protect(&self) {
        for (page, how) in [(HOLE, libc::PROT_NONE), (FIXED, libc::PROT_READ)] {
            // SAFETY: both are in the window, and nobody has a reference to either.
            let set = unsafe { libc::mprotect(page as *mut _, PAGE as usize, how) };
            assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
        }
    }
    fn at(&self, at: u64, len: usize) -> Racy<'_> {
        self.window.part((at - BASE) as usize, len).unwrap()
    }
    /// Runs the code at `entry`, which ends with a jump through [`BACK`]. Says why, if it ended before.
    fn run(&self, entry: u64, regs: &mut Regs) -> Option<Fault> {
        let native = NATIVE as *mut Native;
        // SAFETY: it lies in the window, and so does every address that the code gets. The code returns here with
        // whatever registers it likes, and this puts the host's back. While it runs there are no signals.
        unsafe {
            (*native).regs = *regs;
            (*native).entry = entry;
            (*native).fault = None;
            asm!(
                "mov [{host}], rsp",
                "mov [{host} + 8], rbx",
                "mov [{host} + 16], rbp",
                "rdfsbase rax",
                "mov [{host} + 24], rax",
                "rdgsbase rax",
                "mov [{host} + 32], rax",
                "lea rax, [rip + 2f]",
                "mov [{back}], rax",
                "fxsave64 [{host_fp}]",
                "fxrstor64 [{fp}]",
                ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
                "vinsertf128 ymm\\i, ymm\\i, [{high} + 16 * \\i], 1",
                ".endr",
                "mov rax, [{fs}]",
                "wrfsbase rax",
                "mov rax, [{gs}]",
                "wrgsbase rax",
                "push qword ptr [{flags}]",
                "popfq",
                "mov rax, [{gpr}]",
                "mov rcx, [{gpr} + 8]",
                "mov rdx, [{gpr} + 16]",
                "mov rbx, [{gpr} + 24]",
                "mov rsp, [{gpr} + 32]",
                "mov rbp, [{gpr} + 40]",
                "mov rsi, [{gpr} + 48]",
                "mov rdi, [{gpr} + 56]",
                "mov r8, [{gpr} + 64]",
                "mov r9, [{gpr} + 72]",
                "mov r10, [{gpr} + 80]",
                "mov r11, [{gpr} + 88]",
                "mov r12, [{gpr} + 96]",
                "mov r13, [{gpr} + 104]",
                "mov r14, [{gpr} + 112]",
                "mov r15, [{gpr} + 120]",
                "jmp qword ptr [{entry}]",
                "2:",
                "mov [{gpr}], rax",
                "mov [{gpr} + 8], rcx",
                "mov [{gpr} + 16], rdx",
                "mov [{gpr} + 24], rbx",
                "mov [{gpr} + 32], rsp",
                "mov [{gpr} + 40], rbp",
                "mov [{gpr} + 48], rsi",
                "mov [{gpr} + 56], rdi",
                "mov [{gpr} + 64], r8",
                "mov [{gpr} + 72], r9",
                "mov [{gpr} + 80], r10",
                "mov [{gpr} + 88], r11",
                "mov [{gpr} + 96], r12",
                "mov [{gpr} + 104], r13",
                "mov [{gpr} + 112], r14",
                "mov [{gpr} + 120], r15",
                "rdfsbase rax",
                "mov [{fs}], rax",
                "rdgsbase rax",
                "mov [{gs}], rax",
                "mov rax, [{host} + 24]",
                "wrfsbase rax",
                "mov rax, [{host} + 32]",
                "wrgsbase rax",
                "mov rsp, [{host}]",
                "pushfq",
                "pop qword ptr [{flags}]",
                "cld",
                "mov rbx, [{host} + 8]",
                "mov rbp, [{host} + 16]",
                "fxsave64 [{fp}]",
                ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
                "vextractf128 [{high} + 16 * \\i], ymm\\i, 1",
                ".endr",
                "vzeroupper",
                "fxrstor64 [{host_fp}]",
                host = const HOST,
                back = const BACK,
                host_fp = const HOST_FP,
                fp = const FP,
                high = const HIGH,
                flags = const FLAGS,
                fs = const FS,
                gs = const GS,
                gpr = const GPR,
                entry = const ENTRY,
                out("rax") _, out("rcx") _, out("rdx") _, out("rsi") _, out("rdi") _,
                out("r8") _, out("r9") _, out("r10") _, out("r11") _,
                out("r12") _, out("r13") _, out("r14") _, out("r15") _,
            );
            *regs = (*native).regs;
            (*native).fault
        }
    }
}

const PML4: u64 = 0x1000;
/// Where the window lies in the guest's RAM.
const FRAME: u64 = 8 << 20;
const RAM: u64 = 16 << 20;
const GEN: OwnerGeneration = OwnerGeneration::FIRST;

/// The engine's memory: the window, and nothing else.
struct Guest {
    ram: GuestRam,
    place: LinearPlacement,
    extents: ExtentTable,
}
impl Guest {
    fn new() -> Guest {
        let ram = GuestRam::new(Gpa(0), RAM).unwrap();
        let put = |at, value: u64| ram.bytes(Gpa(at), 8).unwrap().write(0, &value).unwrap();
        // Present, writable, and the program's.
        put(PML4, 0x2000 | 7);
        put(0x2000 + (BASE >> 30) * 8, 0x3000 | 7);
        for code in (BASE..FIXED).step_by(BIG_PAGE as usize) {
            let entry = 0x3000 + ((code >> 21) & 0x1ff) * 8;
            put(entry, (code - BASE + FRAME) | 1 << 7 | 7);
        }
        put(0x3000 + ((FIXED >> 21) & 0x1ff) * 8, 0x4000 | 7);
        for page in (FIXED..HOLE).step_by(PAGE as usize) {
            let writable = if page == FIXED { 0 } else { 2 };
            put(
                0x4000 + ((page >> 12) & 0x1ff) * 8,
                (page - BASE + FRAME) | 5 | writable,
            );
        }
        let mut extents = ExtentTable::new();
        assert!(extents.install(ExtentRecord::new(FrameGpa::new(0), RAM, GEN)));
        let root = RootGpa::page_aligned(FrameGpa::new(PML4)).unwrap();
        assert!(extents.set_root_generation(root, GEN));
        let (base, len) = ram.mapping();
        // SAFETY: `ram` stays as long as the placement does.
        let place = unsafe { LinearPlacement::with_x86_defaults(base.as_ptr().addr(), len) };
        Guest {
            ram,
            place: place.unwrap(),
            extents,
        }
    }
    fn at(&self, at: u64, len: usize) -> Racy<'_> {
        self.ram.bytes(Gpa(at - BASE + FRAME), len as u64).unwrap()
    }
}
// SAFETY: it has the RAM, and only one thread uses it.
unsafe impl SoftMmuMemory for Guest {
    fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R {
        f(&self.place)
    }
    fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R {
        f(&self.extents)
    }
    fn with_extents_mut<R>(&mut self, f: impl FnOnce(&mut ExtentTable) -> R) -> R {
        f(&mut self.extents)
    }
    fn is_seat_member(&self, seat: &SoftVcpuSeat) -> bool {
        self.extents.is_member(seat)
    }
}

type Data = [u8; DATA_LEN];

struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut all = [0; N];
        for part in all.chunks_mut(8) {
            part.copy_from_slice(&bytes_of(&self.next())[..part.len()]);
        }
        all
    }
    fn below(&mut self, end: u64) -> u64 {
        self.next() % end
    }
    fn one_of<T: Copy, const N: usize>(&mut self, all: [T; N]) -> T {
        all[self.next() as usize % N]
    }
}

struct Case {
    insn: Instruction,
    bytes: Vec<u8>,
    at: u64,
}
impl Case {
    fn text(&self) -> String {
        let mut text = format!("{:?}:", self.insn.code());
        for byte in &self.bytes {
            write!(text, " {byte:02x}").unwrap();
        }
        text
    }
}

/// What a branch jumps over, if it does: `mov $1, %r15d`.
const JUMPED_OVER: [u8; 6] = [0x41, 0xbf, 1, 0, 0, 0];

fn is_prefix(byte: &u8) -> bool {
    matches!(
        byte,
        0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3
    )
}

/// Does it write or read all that the x87 has, or most of it?
fn keeps_state(case: &Case) -> bool {
    use Mnemonic::*;
    matches!(
        case.insn.mnemonic(),
        Fxsave | Fxsave64 | Fxrstor | Fxrstor64 | Fnsave | Frstor | Fnstenv | Fldenv
    )
}
/// `CMPS` or `SCAS` with `REPE` or `REPNE`?
fn compares_again_and_again(case: &Case) -> bool {
    use Mnemonic::*;
    (case.insn.has_repe_prefix() || case.insn.has_repne_prefix())
        && case.insn.is_string_instruction()
        && matches!(
            case.insn.mnemonic(),
            Cmpsb | Cmpsw | Cmpsd | Cmpsq | Scasb | Scasw | Scasd | Scasq
        )
}
/// What comes behind the prefixes and `REX`.
fn opcode(bytes: &[u8]) -> &[u8] {
    match bytes {
        [first, rest @ ..] if is_prefix(first) || matches!(first, 0x40..=0x4f) => opcode(rest),
        all => all,
    }
}

/// The same instruction with something in front that it needn't have: FS or GS, `LOCK`, a prefix that mostly means nothing,
/// and a `REX` that turns some of its registers into R8 to R15. `None` if it became something that we can't aim.
fn dressed(bytes: &[u8], random: &mut Random) -> Option<(Instruction, Vec<u8>)> {
    let (front, rest) = bytes.split_at(bytes.iter().take_while(|b| is_prefix(b)).count());
    let (rex, rest) = match rest {
        [rex @ 0x40..=0x4f, rest @ ..] => (*rex, rest),
        _ => (0, rest),
    };
    let segment = random.one_of([&[][..], &[], &[0x64], &[0x65]]);
    let lock = random.one_of([&[][..], &[], &[], &[0xf0]]);
    let idle = random.one_of([
        &[][..],
        &[],
        &[],
        &[],
        &[],
        &[],
        &[0x2e],
        &[0x3e],
        &[0x26],
        &[0x36],
        &[0xf2],
        &[0xf3],
    ]);
    let more = random.one_of([0, 0x40, 0x41, 0x42, 0x44, 0x45, 0x46, 0x47]);
    let rex = [rex | more];
    let rex = if rex == [0] { &[][..] } else { &rex };
    let new = [segment, idle, lock, front, rex, rest].concat();
    let insn = Decoder::with_ip(64, &new, 0, DecoderOptions::NONE).decode();
    if insn.is_invalid() {
        // `#UD`, or `#GP` if it's too long. Neither looks at an operand.
        return (!lock.is_empty() || new.len() > 15).then_some((insn, new));
    }
    let (base, index) = (insn.memory_base(), insn.memory_index());
    let fits = base == Register::None
        || base != index && [3, 4, 11, 12].contains(&carrick_soft_x86::gpr_index(base)?);
    (insn.len() == new.len() && wanted(&insn) && (fits || insn.mnemonic() == Mnemonic::Lea))
        .then_some((insn, new))
}
/// How many times each case is dressed up.
const DRESSED: usize = 4;

/// Every kind of instruction, in every size: with registers, and with memory at `[RBX]`, at `[RBX+RDX-0x78]`, on the
/// stack, at an address of its own, and at a distance from itself. And each of them [`dressed`].
fn cases() -> Vec<Case> {
    let mut all = BTreeMap::new();
    let mut add = |bytes: Vec<u8>| {
        let insn = Decoder::with_ip(64, &bytes, 0, DecoderOptions::NONE).decode();
        let bytes = &bytes[..insn.len()];
        // Only what `start` can point into the data. Nothing is lost: this is one encoding of many.
        let (base, to) = (insn.memory_base(), insn.memory_displacement64());
        let fits = [Register::RBX, Register::EBX, Register::RSP, Register::ESP].contains(&base)
            || base == Register::None && to == ABSOLUTE
            || insn.is_ip_rel_memory_operand() && to == ABSOLUTE + bytes.len() as u64;
        // `LEA` only computes an address, so it may have any.
        if insn.op_kinds().any(|k| k == OpKind::Memory) && !fits && insn.mnemonic() != Mnemonic::Lea
        {
            return;
        }
        // The same kind may come with several prefixes, or with memory and without.
        let prefix = |p: u8| bytes[..bytes.len().min(4)].contains(&p);
        let form = (
            insn.code(),
            prefix(0x66),
            prefix(0x67),
            prefix(0x48),
            insn.op_kinds().any(|k| k == OpKind::Memory),
            insn.memory_base(),
            insn.memory_index(),
        );
        all.entry(form).or_insert((insn, bytes.to_vec()));
    };
    let sizes = [&[][..], &[0x66], &[0x67], &[0x66, 0x67]];
    let repeats = [&[][..], &[0xf2], &[0xf3]];
    let prefixes: Vec<_> = (sizes.iter())
        .flat_map(|size| repeats.map(|repeat| [size, repeat].concat()))
        .flat_map(|p| [p.clone(), [&p[..], &[0x48]].concat()])
        .collect();
    // First what needs numbers of its own: a small frame, an address in the data, a short jump.
    for prefixes in &prefixes {
        // Where 32 bits of an address make a difference: 2 GiB back, and far up.
        add([prefixes, &[0x8d, 0x05, 0, 0, 0, 0x80][..]].concat());
        add([prefixes, &[0x8d, 0x04, 0x25, 0, 0, 0, 0x80][..]].concat());
        for levels in 0..4 {
            add([prefixes, &[0xc8, 0x20, 0, levels][..]].concat());
        }
        for opcode in 0xa0..=0xa3 {
            add([prefixes, &[opcode][..], bytes_of(&ABSOLUTE)].concat());
        }
        for opcode in (0x70..=0x7f).chain(0xe0..=0xe3) {
            add([prefixes, &[opcode, JUMPED_OVER.len() as u8][..]].concat());
        }
        for opcode in 0x80..=0x8f {
            let end = [0x0f, opcode, JUMPED_OVER.len() as u8, 0, 0, 0];
            add([prefixes, &end[..]].concat());
        }
    }
    for prefixes in &prefixes {
        for opcode in 0..=255 {
            for map in [&[][..], &[0x0f], &[0x0f, 0x38], &[0x0f, 0x3a]] {
                let mut end = |address: &[u8]| {
                    add([prefixes, map, &[opcode], address, &[0x88, 1, 0, 0x90, 0, 0]].concat());
                };
                let whole = &(ABSOLUTE as u32);
                for registers in 0xc0..=0xff {
                    end(&[registers]);
                }
                for middle in 0..8 {
                    end(&[3 | middle << 3]);
                    end(&[0x44 | middle << 3, 0x13, 0x88]);
                    end(&[0x44 | middle << 3, 0x24, 0x10]);
                    end(&[&[0x04 | middle << 3, 0x25], bytes_of(whole)].concat());
                    end(&[&[0x05 | middle << 3], bytes_of(whole)].concat());
                }
            }
        }
    }
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let all: Vec<_> = (all.into_values().filter(|(insn, _)| wanted(insn)))
        .flat_map(|(insn, bytes)| {
            let more: Vec<_> = (0..DRESSED)
                .filter_map(|_| dressed(&bytes, &mut random))
                .collect();
            [(insn, bytes)].into_iter().chain(more)
        })
        .collect();
    (all.into_iter().enumerate())
        .map(|(i, (_, mut bytes))| {
            let at = BASE + i as u64 * SLOT;
            let mut decoder = Decoder::with_ip(64, &bytes, at, DecoderOptions::NONE);
            let mut insn = decoder.decode();
            if insn.is_ip_rel_memory_operand() && insn.mnemonic() != Mnemonic::Lea {
                let field = decoder.get_constant_offsets(&insn).displacement_offset();
                let distance = (ABSOLUTE - insn.next_ip()) as u32;
                bytes[field..field + 4].copy_from_slice(bytes_of(&distance));
                insn = Decoder::with_ip(64, &bytes, at, DecoderOptions::NONE).decode();
            }
            Case { insn, bytes, at }
        })
        .collect()
}

fn wanted(insn: &Instruction) -> bool {
    !insn.is_invalid() && insn.encoding() == EncodingKind::Legacy
}
/// Can both run it, and can we compare what they did?
fn comparable(case: &Case) -> bool {
    // Where this AMD CPU isn't as Intel's manual says, and the engine is one of Intel's:
    let amd = match opcode(&case.bytes) {
        // `LOCK VERW` with memory is `#GP`, and `LOCK MOV CR0` is `MOV CR8`. Both should be `#UD`.
        [0x0f, 0x00, modrm, ..] => case.insn.is_invalid() && modrm >> 3 & 7 == 5,
        [0x0f, 0x20 | 0x22, modrm, ..] => case.insn.is_invalid() && modrm >> 3 & 7 == 0,
        // `MOVSXD` to 16 bits reads 32 from memory. It should be 16.
        [0x63, modrm, ..] => case.insn.op0_register().size() == 2 && *modrm < 0xc0,
        _ => false,
    };
    if amd {
        return false;
    }
    match classify(&case.bytes, 0).unwrap().class {
        // The engine refuses it, and must say so.
        InsnClass::Body | InsnClass::InvalidOpcode => true,
        // With `66`, AMD's CPUs jump to an address of 16 bits, and Intel's don't. And this one takes `F2` and `F3` before
        // `LOOPE` and `LOOPNE` for something that the manual doesn't tell of.
        InsnClass::ControlFlow(CflowKind::ConditionalBranch { .. }) => {
            let repeats = case.bytes.iter().any(|b| matches!(b, 0xf2 | 0xf3));
            let special = case.bytes.contains(&0x66) || repeats && case.insn.is_loopcc();
            !special
        }
        InsnClass::ControlFlow(_) | InsnClass::Syscall => false,
        InsnClass::Sensitive(op) => matches!(
            op,
            SensitiveOp::Stmxcsr
                | SensitiveOp::Fxsave
                | SensitiveOp::Fnstenv
                | SensitiveOp::Fldenv
                | SensitiveOp::Fnsave
                | SensitiveOp::Frstor
        ),
    }
}

/// Somewhere near `normal`, or where a page ends and the next one is gone or can't be written.
fn place(random: &mut Random, size: u64, normal: u64) -> u64 {
    let mut back = random.below(2 * size + 2);
    if random.below(2) == 0 {
        back &= !0xf;
    }
    match random.below(8) {
        0 | 1 => normal,
        2 | 3 => normal + random.below(64),
        // `normal` begins a page, so this is across two.
        4 | 5 => normal - back,
        6 => HOLE - back,
        _ => DATA - back,
    }
}
/// What the register holds: a number, or where a segment begins.
fn value(regs: &Regs, r: Register) -> u64 {
    if r == Register::FS {
        regs.fs
    } else if r == Register::GS {
        regs.gs
    } else {
        let whole = carrick_soft_x86::gpr_index(r).map_or(0, |i| regs.gpr[i]);
        whole & (u64::MAX >> (64 - 8 * r.size().max(1)))
    }
}
/// The x87's control and status word. The status says that an exception waits if there is one that isn't masked.
fn x87_state(random: &mut Random) -> [u16; 2] {
    if random.below(2) == 0 {
        return [0x37f, 0];
    }
    let control = random.next() as u16 & 0xf3f | 0x40;
    let status = random.next() as u16 & 0x7f7f;
    let waits = status & !control & 0x3f != 0;
    [control, status | if waits { 0x8080 } else { 0 }]
}

/// Makes a number that is no address on any host. With page tables of four levels an address has 48 bits, and with five it has
/// 57. All bits above are like its highest one. `WRFSBASE` asks for as many as the host's kernel uses (volume 3A, 4.5.3).
fn no_address(number: u64) -> u64 {
    (number | 1 << 63) & !(1 << 62)
}
#[test]
fn no_address_is_one_on_no_host() {
    let is_address = |va: u64, bits: u32| {
        let above = 64 - bits;
        (va.cast_signed() << above >> above).cast_unsigned() == va
    };
    // The last one came up in `every_size`, and a Xeon 8370C took it (#4681).
    for number in [0, u64::MAX, 1 << 62, u64::MAX >> 1, 0xffcd_2dd1_310a_6850] {
        let made = no_address(number);
        for bits in [48, 57] {
            assert!(!is_address(made, bits), "{made:x} is one with {bits} bits");
        }
    }
}

/// What both begin with. `None` if this instruction would reach out of the data and the two pages beside it, or if its
/// address is canonical only with FS or GS.
fn start(case: &Case, random: &mut Random) -> Option<(Regs, Box<Data>)> {
    let insn = &case.insn;
    let mut data = Box::new(random.bytes::<DATA_LEN>());
    let canonical = |random: &mut Random| (random.next().cast_signed() >> 16).cast_unsigned();
    let mut regs = Regs {
        fs: canonical(random),
        gs: canonical(random),
        gpr: std::array::from_fn(|_| random.next()),
        flags: 0x202 | random.next() & 0xcd5,
        unused: 0,
        fp: [0; 512],
        high: random.bytes(),
    };
    let mut factory = InstructionInfoFactory::new();
    let memory = factory.info(insn).used_memory();
    let used = |memory: &&UsedMemory| memory.access() != OpAccess::NoMemAccess;
    let size = |memory: &UsedMemory| memory.memory_size().size() as u64;
    let largest = memory.iter().filter(used).map(size).max().unwrap_or(0);
    if matches!(insn.mnemonic(), Mnemonic::Div | Mnemonic::Idiv) && random.below(4) != 0 {
        // Mostly numbers whose quotient fits.
        let low = regs.gpr[reg::RAX].cast_signed() >> random.below(64);
        let high = if insn.mnemonic() == Mnemonic::Div {
            0
        } else {
            low >> 63
        };
        regs.gpr[reg::RAX] = low.cast_unsigned();
        regs.gpr[reg::RDX] = high.cast_unsigned();
    }
    // Everything that is an address by itself points into the data.
    for (i, r) in [reg::RBX, reg::RSP, reg::RBP, reg::RSI, reg::RDI]
        .into_iter()
        .enumerate()
    {
        regs.gpr[r] = place(random, largest, DATA + OPERAND as u64 * (i as u64 + 1));
    }
    let operand = regs.gpr[reg::RBX];
    let counts =
        insn.is_string_instruction() || insn.is_loop() || insn.is_loopcc() || insn.is_jcx_short();
    if counts {
        // 0 and 1 are where it matters, with something above them or without.
        regs.gpr[reg::RCX] = (random.next() % 4) | ((random.next() % 2 * random.next()) << 32);
        if insn.is_string_instruction() {
            regs.gpr[reg::RCX] &= 3;
        }
    }
    let of = carrick_soft_x86::gpr_index;
    let (base, index) = (insn.memory_base(), insn.memory_index());
    if matches!(
        insn.mnemonic(),
        Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc
    ) {
        // It counts bits from the operand's address on, as far as the register says.
        for r in 0..16 {
            if insn.op1_kind() == OpKind::Register && ![of(base), Some(reg::RSP)].contains(&Some(r))
            {
                regs.gpr[r] &= 0xff;
            }
        }
    }
    // Nobody else needs RSP where it is, so any other base can make up for an index and a segment anywhere.
    let movable = of(base).filter(|b| *b != reg::RSP);
    if movable.is_none()
        && let Some(index) = of(index)
    {
        regs.gpr[index] = random.below(64);
    }
    if movable.is_none() || base.size() != 8 {
        for (segment, begins) in [(Register::FS, &mut regs.fs), (Register::GS, &mut regs.gs)] {
            if insn.segment_prefix() == segment {
                *begins = random.below(64);
            }
        }
    }
    if let Some(base) = movable {
        // They make the address together, and it may wrap around.
        let rest = value(&regs, index)
            .wrapping_mul(insn.memory_index_scale().into())
            .wrapping_add(insn.memory_displacement64())
            .wrapping_add(value(&regs, insn.segment_prefix()));
        regs.gpr[base] = operand.wrapping_sub(rest);
        // The manual adds FS or GS first, and then asks whether the address is canonical (volume 3A, 3.4.4 and 4.5.1). AMD's
        // CPUs also ask before.
        let before = operand.wrapping_sub(value(&regs, insn.segment_prefix()));
        let canonical = |va: u64| va.wrapping_add(1 << 47) >> 48 == 0;
        if !canonical(before) || !canonical(before.wrapping_add(largest.max(64))) {
            return None;
        }
    }
    // An address of 32 bits doesn't look at the rest of the register.
    if memory.iter().any(|m| m.address_size() == CodeSize::Code32) {
        for r in [movable.unwrap_or(reg::RBX), reg::RSI, reg::RDI] {
            regs.gpr[r] = regs.gpr[r] & 0xffff_ffff | random.next() << 32;
        }
    }
    if matches!(insn.mnemonic(), Mnemonic::Wrfsbase | Mnemonic::Wrgsbase)
        && let Some(from) = of(insn.op0_register())
    {
        regs.gpr[from] = match random.below(4) {
            0 => no_address(regs.gpr[from]),
            _ => canonical(random),
        };
    }
    if matches!(insn.mnemonic(), Mnemonic::Popf | Mnemonic::Popfq) {
        // Not those that stop the program: TF, NT and AC.
        let top = regs.gpr[reg::RSP].wrapping_sub(DATA) as usize;
        for (byte, bits) in [(1, 0x41), (2, 4)] {
            if let Some(byte) = data.get_mut(top.wrapping_add(byte)) {
                *byte &= !bits;
            }
        }
    }
    let [control, status] = x87_state(random);
    regs.fp[..2].copy_from_slice(bytes_of(&control));
    regs.fp[2..4].copy_from_slice(bytes_of(&status));
    regs.fp[4] = random.next() as u8;
    regs.fp[24..28].copy_from_slice(bytes_of(&0x1f80u32));
    for register in 0..8 {
        let at = 32 + register * 16;
        // Mostly numbers near 1. And infinite ones, some that are none, and 0 or nearly.
        let (exponent, fraction) = match random.below(8) {
            0 => (0x7fff, random.next() >> random.one_of([1, 63]) | 1 << 63),
            1 => (0, random.next() >> random.one_of([1, 63])),
            _ => (0x3ff0 + random.next() as u16 % 32, random.next() | 1 << 63),
        };
        let sign = (random.below(2) as u16) << 15;
        regs.fp[at..at + 8].copy_from_slice(bytes_of(&fraction));
        regs.fp[at + 8..at + 10].copy_from_slice(bytes_of(&(sign | exponent)));
    }
    regs.fp[160..416].copy_from_slice(&random.bytes::<256>());
    let inside = memory.iter().filter(used).all(|memory| {
        let from = memory.virtual_address(0, |r, _, _| Some(value(&regs, r)));
        from.is_some_and(|from| FIXED <= from && from + size(memory) <= HOLE + PAGE)
    });
    // What the engine refuses never gets that far.
    let refused = classify(&case.bytes, 0).unwrap().class == InsnClass::InvalidOpcode;
    (inside || refused).then_some((regs, data))
}

/// The arithmetic flags and DF, but for those that this instruction leaves undefined.
fn defined(insn: &Instruction) -> u64 {
    let undefined = insn.rflags_undefined();
    [
        (RflagsBits::CF, 0),
        (RflagsBits::PF, 2),
        (RflagsBits::AF, 4),
        (RflagsBits::ZF, 6),
        (RflagsBits::SF, 7),
        (RflagsBits::DF, 10),
        (RflagsBits::OF, 11),
    ]
    .into_iter()
    .filter(|(flag, _)| undefined & flag == 0)
    .fold(0, |all, (_, bit)| all | 1 << bit)
}

#[derive(Debug)]
enum Ended {
    Done,
    Fault(Fault),
    /// The engine doesn't have it, and says so.
    Lacks,
    Otherwise(SoftCpuExit),
}
fn run(cpu: &mut SoftCpu, guest: &mut Guest, case: &Case, regs: &mut Regs) -> Ended {
    let ctx = cpu.context_mut();
    ctx.gpr = regs.gpr;
    ctx.rflags = regs.flags;
    ctx.fxsave.0 = regs.fp;
    ctx.ymm_hi128 = regs.high;
    ctx.set_fs_base(regs.fs).unwrap();
    ctx.set_gs_base(regs.gs).unwrap();
    (ctx.x87_code_selector, ctx.x87_data_selector) = (0, 0);
    ctx.rip = case.at;
    let ended = loop {
        match cpu.step_block(guest).unwrap() {
            SoftCpuExit::Continue { .. } => {}
            SoftCpuExit::Syscall { .. } => break Ended::Done,
            SoftCpuExit::Exception(e)
                if e.vector == X86ExceptionVector::InvalidOpcode
                    && cpu.lacking().is_some_and(|l| l.rip == case.at) =>
            {
                break Ended::Lacks;
            }
            SoftCpuExit::Exception(e) => {
                break Ended::Fault(Fault {
                    vector: e.vector as u8,
                    error: e.error_code.unwrap_or(0).into(),
                    cr2: e.cr2,
                    rip: e.rip,
                });
            }
            other @ (SoftCpuExit::Hlt { .. }
            | SoftCpuExit::Sensitive { .. }
            | SoftCpuExit::SoftwareInterrupt { .. }) => break Ended::Otherwise(other),
        }
    };
    let ctx = cpu.context();
    regs.gpr = ctx.gpr;
    regs.flags = ctx.rflags;
    regs.fp = ctx.fxsave.0;
    regs.high = ctx.ymm_hi128;
    (regs.fs, regs.gs) = (ctx.fs_base(), ctx.gs_base());
    ended
}

/// What an instruction left behind.
#[derive(Clone)]
struct After {
    fault: Option<Fault>,
    regs: Regs,
    data: Box<Data>,
}
impl After {
    fn faults_on_a_page(&self) -> bool {
        self.fault.is_some_and(|fault| fault.vector == 14)
    }
}

/// The x87's status word.
const STATUS: std::ops::Range<usize> = 2..4;
/// Which register is ST0. MM0 is always the first one, wherever ST0 is.
fn top(regs: &Regs) -> usize {
    usize::from(regs.fp[3] >> 3 & 7)
}

/// Does it write to memory at an address of its own?
fn stores(case: &Case) -> bool {
    let mut factory = InstructionInfoFactory::new();
    let memory = factory.info(&case.insn).used_memory();
    (memory.iter()).any(|m| matches!(m.access(), OpAccess::Write | OpAccess::ReadWrite))
}

/// An x87 instruction should store a number that doesn't fit, and the program wants to hear of that. So nothing is stored.
/// And nothing can be, because the page is missing. AMD's CPUs look at the page first, and so does the engine. Intel's
/// (seen on a Xeon 6975P-C, #4681) look at the number first, and then never ask for the page.
///
/// Then all is as before, but the exception waits. An inexact number is no reason: that one is stored.
fn number_came_first(case: &Case, before: (&Regs, &Data), soft: &After, real: &After) -> bool {
    const INEXACT: u8 = 1 << 5;
    const WAITS: u8 = 1 << 7;
    let [control, status] = [real.regs.fp[0], real.regs.fp[2]];
    let why = status & !control & 0x3f & !INEXACT;
    let waits = |regs: &Regs| regs.fp[2] & WAITS != 0;
    let mut undone = real.regs;
    undone.fp[STATUS].copy_from_slice(&before.0.fp[STATUS]);
    let x87 = matches!(opcode(&case.bytes), [0xd8..=0xdf, ..]);
    x87 && stores(case)
        && soft.faults_on_a_page()
        && real.fault.is_none()
        && !waits(before.0)
        && waits(&real.regs)
        && why != 0
        && top(&real.regs) == top(before.0)
        && differences(case, before, (&undone, &real.data)).is_none()
}

/// An MMX instruction makes the x87's first register ST0, and says that all of them are in use (volume 3A, 15.2). Where the
/// page is missing that it wants to store to, an Intel CPU (the same) has done that already. AMD's haven't, and the engine
/// hasn't either.
///
/// If the CPU was that early, this does the same to what the engine left. Both have the same fault.
fn top_came_first(case: &Case, soft: &mut After, real: &After) -> bool {
    let mmx = (0..case.insn.op_count()).any(|i| case.insn.op_register(i).is_mm());
    let from = top(&soft.regs);
    let early = mmx && stores(case) && soft.faults_on_a_page() && from != 0 && top(&real.regs) == 0;
    if early {
        let old = soft.regs.fp;
        soft.regs.fp[3] &= !(7 << 3);
        soft.regs.fp[4] = 0xff;
        for register in 0..8 {
            let was = 32 + (register + 8 - from) % 8 * 16;
            soft.regs.fp[32 + register * 16..][..16].copy_from_slice(&old[was..][..16]);
        }
    }
    early
}

/// Did the CPU give the engine's answer, or another one that is right as well?
#[derive(Debug, PartialEq, Eq)]
enum Alike {
    Yes,
    BothRight,
}

/// How the engine and the real CPU differ, if one of them is wrong. Both began with the same.
fn compare(
    case: &Case,
    before: (&Regs, &Data),
    mut soft: After,
    mut real: After,
) -> Result<Alike, String> {
    let mnemonic = case.insn.mnemonic();
    let masked = mnemonic == Mnemonic::Maskmovdqu;
    if masked && soft.fault.is_none() && real.fault.is_some() {
        // A CPU may look at a page although the mask leaves it out.
        return Ok(Alike::BothRight);
    }
    if number_came_first(case, before, &soft, &real) {
        return Ok(Alike::BothRight);
    }
    // Of what is long, the manual doesn't say which byte a fault names. It is in the same page.
    let page = |fault: Fault| Fault {
        cr2: fault.cr2.map(|at| at & !(PAGE - 1)),
        ..fault
    };
    let same = if masked || keeps_state(case) {
        soft.fault.map(page) == real.fault.map(page)
    } else {
        soft.fault == real.fault
    };
    if !same {
        let (soft, real) = (soft.fault, real.fault);
        return Err(format!("{}: {soft:x?}, not {real:x?}", case.text()));
    }
    if matches!(mnemonic, Mnemonic::Fxsave | Mnemonic::Fxsave64) {
        // Which bits of MXCSR there are: AMD's CPUs have one more, 17, and the engine is one of Intel's. And what is
        // behind the last register. That is reserved, and this CPU leaves it alone.
        let area = (case.insn).virtual_address(0, 0, |r, _, _| Some(value(before.0, r)));
        for part in [28..32, 416..464] {
            for byte in part {
                let at = (area.unwrap() + byte).wrapping_sub(DATA) as usize;
                if let (Some(a), Some(b)) = (soft.data.get(at), real.data.get_mut(at)) {
                    *b = *a;
                }
            }
        }
    }
    if soft.fault.is_some() && compares_again_and_again(case) && soft.regs.flags == before.0.flags {
        // The manual has the flags as they were before the instruction, and the engine does that. AMD's CPUs leave
        // those of the last comparison.
        real.regs.flags = soft.regs.flags;
    }
    let early = top_came_first(case, &mut soft, &real);
    match differences(case, (&soft.regs, &soft.data), (&real.regs, &real.data)) {
        None if early => Ok(Alike::BothRight),
        None => Ok(Alike::Yes),
        Some(text) if early => Err(format!("{text} {:x?}, and TOP came first", soft.fault)),
        Some(text) => Err(format!("{text} {:x?}", soft.fault)),
    }
}

/// How the two differ, if they do.
fn differences(case: &Case, soft: (&Regs, &Data), real: (&Regs, &Data)) -> Option<String> {
    let mut text = String::new();
    for (i, (a, b)) in soft.0.gpr.iter().zip(&real.0.gpr).enumerate() {
        if a != b {
            write!(text, " r{i} is {a:x}, not {b:x};").unwrap();
        }
    }
    for (name, a, b) in [("FS", soft.0.fs, real.0.fs), ("GS", soft.0.gs, real.0.gs)] {
        if a != b {
            write!(text, " {name} begins at {a:x}, not {b:x};").unwrap();
        }
    }
    let flags = defined(&case.insn);
    let (a, b) = (soft.0.flags & flags, real.0.flags & flags);
    if a != b {
        write!(text, " the flags are {a:x}, not {b:x};").unwrap();
    }
    // Where the last x87 instruction and its operand were, a CPU may keep or not.
    let begins = |regs: &Regs| Cursor::new(&regs.fp).take::<[u16; 3]>().unwrap();
    let (a, b) = (begins(soft.0), begins(real.0));
    if a != b {
        write!(
            text,
            " x87 control, status and tags are {a:x?}, not {b:x?};"
        )
        .unwrap();
    }
    for part in [24..28, 32..416] {
        for i in part {
            let (a, b) = (soft.0.fp[i], real.0.fp[i]);
            if a != b {
                write!(text, " byte {i} of FXSAVE's image is {a:x}, not {b:x};").unwrap();
                break;
            }
        }
    }
    if let Some(i) = (0..256).find(|&i| soft.0.high[i] != real.0.high[i]) {
        let (a, b) = (soft.0.high[i], real.0.high[i]);
        write!(
            text,
            " byte {} of ymm{} is {a:x}, not {b:x};",
            16 + i % 16,
            i / 16
        )
        .unwrap();
    }
    if soft.1 != real.1 {
        let i = (0..DATA_LEN).find(|&i| soft.1[i] != real.1[i]).unwrap();
        write!(text, " data+{i:x} is {:x}, not {:x};", soft.1[i], real.1[i]).unwrap();
    }
    (!text.is_empty()).then(|| format!("{}:{text}", case.text()))
}

/// Puts the code of every case where both find it.
fn load(all: &[Case], host: &Host, guest: &Guest) {
    for case in all {
        assert!(case.at + SLOT <= FIXED, "too much code");
        let mut code = case.bytes.clone();
        if let InsnClass::ControlFlow(_) = classify(&case.bytes, 0).unwrap().class {
            code.extend(JUMPED_OVER);
        }
        // The guest ends with a system call. The host jumps back.
        let mut ours = [0u8; SLOT as usize];
        ours[..code.len()].copy_from_slice(&code);
        ours[code.len()..][..2].copy_from_slice(&[0x0f, 0x05]);
        guest.at(case.at, ours.len()).copy_from(&ours);
        code.extend([0xff, 0x24, 0x25]);
        code.extend(bytes_of(&(BACK as u32)));
        host.at(case.at, code.len()).copy_from(&code);
    }
}

#[test]
fn every_size_of_every_instruction_is_the_real_cpus() {
    let host = Host::new();
    let mut guest = Guest::new();
    let all: Vec<_> = cases().into_iter().filter(comparable).collect();
    load(&all, &host, &guest);
    let mut random = Random(0x853c_49e6_748f_ea9b);
    // None of these bits stops a program, wherever POPF finds them.
    let fixed = random.bytes::<{ PAGE as usize }>().map(|b| b & 0xba);
    guest.at(FIXED, fixed.len()).copy_from(&fixed);
    host.at(FIXED, fixed.len()).copy_from(&fixed);
    host.protect();
    let mut cpu = SoftCpu::new(&guest.extents).unwrap();
    cpu.context_mut().cr3 = PML4;
    cpu.context_mut().cr4 |= 1 << 16; // FSGSBASE, as the host's kernel has it
    let (mut compared, mut lacking, mut undefined, mut open) = (0, 0, 0, 0);
    let mut faults = BTreeMap::new();
    let mut wrong = Vec::new();
    for case in &all {
        let mut ran = false;
        for _ in 0..RUNS {
            let Some((regs, data)) = start(case, &mut random) else {
                continue;
            };
            let mut soft = regs;
            guest.at(DATA, DATA_LEN).copy_from(&*data);
            ran = true;
            let fault = match run(&mut cpu, &mut guest, case, &mut soft) {
                Ended::Done => None,
                Ended::Fault(fault) if fault.vector == 6 && !case.insn.is_invalid() => {
                    undefined += 1;
                    break;
                }
                Ended::Fault(fault) => Some(fault),
                Ended::Lacks => {
                    lacking += 1;
                    break;
                }
                exit @ Ended::Otherwise(_) => {
                    wrong.push(format!("{}: {exit:?}", case.text()));
                    break;
                }
            };
            let mut real = regs;
            host.at(DATA, DATA_LEN).copy_from(&*data);
            let really = host.run(case.at, &mut real);
            compared += 1;
            if let Some(fault) = really {
                *faults.entry(fault.vector).or_insert(0) += 1;
            }
            let (mut ours, mut theirs) = (data.clone(), data.clone());
            guest.at(DATA, DATA_LEN).copy_to(&mut *ours);
            host.at(DATA, DATA_LEN).copy_to(&mut *theirs);
            let after = |fault, regs, data| After { fault, regs, data };
            let (ours, theirs) = (after(fault, soft, ours), after(really, real, theirs));
            match compare(case, (&regs, &data), ours, theirs) {
                Ok(Alike::Yes) => {}
                Ok(Alike::BothRight) => open += 1,
                Err(text) => {
                    wrong.push(text);
                    break;
                }
            }
            if case.insn.is_invalid() {
                // It never looks at its numbers.
                break;
            }
        }
        if !ran {
            wrong.push(format!("{}: it never ran", case.text()));
        }
    }
    // Not `println`: a test's output is thrown away if it passes. But the log must say which CPU this was.
    let told = format!(
        "every_size on {}: {} cases, {compared} runs. {lacking} lacking, {undefined} undefined, {open} open. Faults: \
         {faults:?}\n",
        cpu_name(),
        all.len()
    );
    std::io::Write::write_all(&mut std::io::stderr(), told.as_bytes()).unwrap();
    assert!(
        wrong.is_empty(),
        "{} are not as on {}:\n{}",
        wrong.len(),
        cpu_name(),
        wrong.join("\n")
    );
}

/// An x87 and an MMX instruction store where there is no page, and a real CPU may answer in two ways. The one at hand gives
/// one of them. The other is made here, so that this doesn't need two CPUs. And whatever comes near to it is still wrong.
#[test]
fn a_real_cpu_may_answer_in_two_ways() {
    let host = Host::new();
    let mut guest = Guest::new();
    let case = |n: u64, bytes: &[u8]| {
        let at = BASE + n * SLOT;
        let insn = Decoder::with_ip(64, bytes, at, DecoderOptions::NONE).decode();
        let bytes = bytes.to_vec();
        Case { insn, bytes, at }
    };
    // `FISTP word ptr [RBX]` and `FILD` from there, `MOVQ [RBX], MM3` and `MOVQ MM3, [RBX]`, and `MOV [RBX], EBX`.
    let all = [
        &[0xdf, 0x1b][..],
        &[0xdf, 0x03],
        &[0x0f, 0x7f, 0x1b],
        &[0x0f, 0x6f, 0x1b],
        &[0x89, 0x1b],
    ];
    let all = [0, 1, 2, 3, 4].map(|n| case(n as u64, all[n]));
    load(&all, &host, &guest);
    host.protect();
    let mut cpu = SoftCpu::new(&guest.extents).unwrap();
    cpu.context_mut().cr3 = PML4;
    let data = Box::new([0x5a; DATA_LEN]);

    // Eight numbers that are all different, and too large for 16 bits. The first is ST4. An invalid number is to be heard of.
    let mut before = Regs {
        gpr: [HOLE; 16],
        flags: 0x202,
        fs: 0,
        gs: 0,
        unused: 0,
        fp: [0; 512],
        high: [0; 256],
    };
    before.fp[..6].copy_from_slice(bytes_of(&[0x37eu16, 4 << 11, 0xf1]));
    before.fp[24..28].copy_from_slice(bytes_of(&0x1f80u32));
    for register in 0..8 {
        let number = &mut before.fp[32 + register * 16..][..10];
        number[..8].copy_from_slice(bytes_of(&(1u64 << 63 | register as u64)));
        number[8..].copy_from_slice(bytes_of(&(0x3fffu16 + 40)));
    }
    let mut both = |case: &Case| -> [After; 2] {
        let (mut soft, mut real) = (before, before);
        guest.at(DATA, DATA_LEN).copy_from(&*data);
        host.at(DATA, DATA_LEN).copy_from(&*data);
        let Ended::Fault(fault) = run(&mut cpu, &mut guest, case, &mut soft) else {
            panic!("{} doesn't fault", case.text());
        };
        let really = host.run(case.at, &mut real);
        [(Some(fault), soft), (really, real)].map(|(fault, regs)| After {
            fault,
            regs,
            data: data.clone(),
        })
    };
    let ask = |case: &Case, soft: &After, real: &After| {
        compare(case, (&before, &data), soft.clone(), real.clone())
    };
    // After the instruction, as it is before it: with this status and these tags.
    let set = |after: &After, status: u16, tags: u16| {
        let mut after = after.clone();
        after.regs.fp[2..6].copy_from_slice(bytes_of(&[status, tags]));
        after
    };
    let with = |after: &After, vector: Option<u8>| After {
        fault: after
            .fault
            .and_then(|f| vector.map(|vector| Fault { vector, ..f })),
        ..after.clone()
    };
    let [x87_store, x87_load, mmx_store, mmx_load, other] = &all;

    let [soft, real] = both(x87_store);
    assert!(soft.faults_on_a_page());
    assert_eq!(ask(x87_store, &soft, &soft), Ok(Alike::Yes));
    assert!(ask(x87_store, &soft, &real).is_ok(), "on {}", cpu_name());
    // "Invalid", and it waits.
    let (top, tags) = (4 << 11, 0xf1);
    let none = with(&soft, None);
    let number_first = set(&none, 0x8081 | top, tags);
    assert_eq!(ask(x87_store, &soft, &number_first), Ok(Alike::BothRight));
    let mut stored = number_first.clone();
    stored.data[OPERAND] ^= 1;
    let mut moved = number_first.clone();
    moved.regs.gpr[reg::RAX] ^= 1;
    for (what, case, soft, real) in [
        ("nothing happened", x87_store, &soft, none.clone()),
        (
            "it doesn't wait",
            x87_store,
            &soft,
            set(&none, 1 | top, tags),
        ),
        (
            "it's only inexact",
            x87_store,
            &soft,
            set(&none, 0x80a0 | top, tags),
        ),
        (
            "the number is gone",
            x87_store,
            &soft,
            set(&none, 0x8081 | 5 << 11, tags),
        ),
        ("it stored something", x87_store, &soft, stored),
        ("another register is new", x87_store, &soft, moved),
        (
            "it's a trap",
            x87_store,
            &soft,
            with(&set(&soft, 0x8081 | top, tags), Some(16)),
        ),
        ("the page is there", x87_store, &none, number_first.clone()),
        ("it only loads", x87_load, &soft, number_first.clone()),
        ("it isn't the x87's", mmx_store, &soft, number_first.clone()),
    ] {
        assert!(ask(case, soft, &real).is_err(), "{what}");
    }
    // An exception that waits already is heard of before anything else.
    let waited = compare(
        x87_store,
        (&number_first.regs, &data),
        set(&soft, 0x8081 | top, tags),
        number_first.clone(),
    );
    assert!(waited.is_err(), "it has waited before");

    let [soft, real] = both(mmx_store);
    assert!(soft.faults_on_a_page());
    assert_eq!(ask(mmx_store, &soft, &soft), Ok(Alike::Yes));
    assert!(ask(mmx_store, &soft, &real).is_ok(), "on {}", cpu_name());
    // MM0 is ST0 now, and was ST4.
    let turned = |after: &After| {
        let mut after = set(after, 0, 0xff);
        after.regs.fp[32..160].rotate_left(64);
        after
    };
    let top_first = turned(&soft);
    assert_eq!(ask(mmx_store, &soft, &top_first), Ok(Alike::BothRight));
    let gp = with(&soft, Some(13));
    let low = set(&soft, 0, tags);
    let ([load, _], [mov, _]) = (both(mmx_load), both(other));
    for (what, case, soft, real) in [
        (
            "the registers are as before",
            mmx_store,
            &soft,
            set(&soft, 0, 0xff),
        ),
        (
            "TOP is another",
            mmx_store,
            &soft,
            set(&top_first, 1 << 11, 0xff),
        ),
        ("some are empty", mmx_store, &soft, set(&top_first, 0, tags)),
        ("TOP was 0 before", mmx_store, &low, set(&low, 0, 0xff)),
        ("the fault is another", mmx_store, &gp, turned(&gp)),
        (
            "there is no fault",
            mmx_store,
            &soft,
            with(&top_first, None),
        ),
        ("it's a load", mmx_load, &load, turned(&load)),
        ("it isn't MMX", other, &mov, turned(&mov)),
    ] {
        assert!(ask(case, soft, &real).is_err(), "{what}");
    }
}

/// Two CPUs can differ where the manual leaves something open.
fn cpu_name() -> String {
    let all = std::fs::read_to_string("/proc/cpuinfo").unwrap();
    let name = all.lines().find(|line| line.starts_with("model name"));
    name.unwrap_or("a CPU without a name").to_owned()
}
/// How often each case runs, each time with other numbers and somewhere else.
const RUNS: usize = 4;

/// Every kind of instruction that has only vector registers, general ones and numbers: SSE and AVX, in every size.
fn vector_cases() -> Vec<Case> {
    let mut all = BTreeMap::new();
    let mut add = |bytes: &[&[u8]]| {
        let bytes = bytes.concat();
        let insn = Decoder::with_ip(64, &bytes, 0, DecoderOptions::NONE).decode();
        let vector = |i| insn.op_register(i).is_xmm() || insn.op_register(i).is_ymm();
        if !(0..insn.op_count()).any(vector)
            || !(insn.op_kinds()).all(|k| matches!(k, OpKind::Register | OpKind::Immediate8))
        {
            return;
        }
        let bytes = bytes[..insn.len()].to_vec();
        all.entry((insn.code(), insn.immediate8()))
            .or_insert((insn, bytes));
    };
    // Registers 1 and 3, and 2 if there is a third. The number says how to round, and what to compare.
    for (opcode, number) in (0..=255).flat_map(|o| [0u8, 1, 0x0a, 0x11, 0xf5].map(|n| (o, n))) {
        let end = [opcode, 0xcb, number];
        for map in [&[0x0f][..], &[0x0f, 0x38], &[0x0f, 0x3a]] {
            for size in [&[][..], &[0x66], &[0xf2], &[0xf3]] {
                add(&[size, map, &end]);
                add(&[size, &[0x48], map, &end]);
            }
        }
        for map in 1..=3 {
            for last in 0..=0xff {
                let two = (!2 & 0xf) << 3;
                if last & 0x78 == 0 {
                    add(&[&[0xc4, 0xe0 | map, last | two], &end]);
                }
            }
        }
    }
    (all.into_values().enumerate())
        .map(|(i, (insn, bytes))| Case {
            insn,
            bytes,
            at: BASE + i as u64 * SLOT,
        })
        .collect()
}

/// A number that floating-point arithmetic finds hard, in `width` bytes.
fn hard(random: &mut Random, width: usize) -> u64 {
    let (exponent, fraction) = if width == 4 { (8, 23) } else { (11, 52) };
    let (top, sign) = ((1u64 << exponent) - 1, random.next() % 2);
    let bias = top / 2;
    let exponent_is = match random.next() % 8 {
        // 0, and what is too small to be normal.
        0 | 1 => 0,
        // Infinity, and what isn't a number.
        2 => top,
        3 => 1 + random.next() % 3,
        4 => top - 1 - random.next() % 3,
        _ => bias - 4 + random.next() % 9,
    };
    let fraction_is = match random.next() % 4 {
        0 => 0,
        1 => 1 << (random.next() % fraction),
        _ => random.next() & ((1 << fraction) - 1),
    };
    (sign << exponent | exponent_is) << fraction | fraction_is
}

/// The CPU's fault arrives as a signal. The program goes on where the code would have jumped to.
extern "C" fn arrived(signal: i32, _: *mut libc::siginfo_t, context: *mut libc::c_void) {
    // SAFETY: the kernel's promise, and `Host::run` has written `back`.
    unsafe {
        let native = NATIVE as *mut Native;
        let context = context.cast::<libc::ucontext_t>();
        let regs = &mut (*context).uc_mcontext.gregs;
        let rip = regs[libc::REG_RIP as usize].cast_unsigned();
        if !(BASE..FIXED).contains(&rip) {
            // Not ours. It comes again, and ends the process.
            libc::signal(signal, libc::SIG_DFL);
            return;
        }
        let vector = regs[libc::REG_TRAPNO as usize] as u8;
        (*native).fault = Some(Fault {
            vector,
            error: regs[libc::REG_ERR as usize].cast_unsigned(),
            cr2: (vector == 14).then_some(regs[libc::REG_CR2 as usize].cast_unsigned()),
            rip,
        });
        regs[libc::REG_RIP as usize] = (*native).back.cast_signed();
    }
}

/// A program can ask for a trap when a sum is inexact, or a number too small. What the registers hold then, and which flags
/// are set, is the CPU's business as well.
#[test]
fn hard_numbers_are_as_hard_as_on_the_real_cpu() {
    let host = Host::new();
    let mut guest = Guest::new();
    let all = vector_cases();
    load(&all, &host, &guest);
    let mut cpu = SoftCpu::new(&guest.extents).unwrap();
    cpu.context_mut().cr3 = PML4;
    cpu.context_mut().xcr0 = 7;
    let mut random = Random(0x853c_49e6_748f_ea9b);
    let data = [0; DATA_LEN];
    let (mut compared, mut traps, mut refused) = (0, 0, 0);
    let mut wrong = Vec::new();
    for case in &all {
        for _ in 0..200 {
            let width = if random.next().is_multiple_of(2) {
                4
            } else {
                8
            };
            let mut fill = |bytes: &mut [u8]| {
                for lane in bytes.chunks_exact_mut(width) {
                    lane.copy_from_slice(&bytes_of(&hard(&mut random, width))[..width]);
                }
            };
            let mut regs = Regs {
                gpr: [0; 16],
                flags: 0x202,
                fs: 0,
                gs: 0,
                unused: 0,
                fp: [0; 512],
                high: [0; 256],
            };
            fill(&mut regs.fp[160..416]);
            fill(&mut regs.high);
            regs.gpr = std::array::from_fn(|_| random.next());
            regs.fp[..2].copy_from_slice(bytes_of(&0x37fu16));
            let control = random.next() as u32 & 0xffff
                | if random.next().is_multiple_of(4) {
                    0x1f80
                } else {
                    0
                };
            regs.fp[24..28].copy_from_slice(bytes_of(&control));
            let (mut soft, mut real) = (regs, regs);
            let ended = run(&mut cpu, &mut guest, case, &mut soft);
            let trapped = match ended {
                Ended::Done => None,
                Ended::Fault(fault) if fault.vector != 6 => Some(fault),
                Ended::Lacks | Ended::Fault(_) => {
                    refused += 1;
                    break;
                }
                Ended::Otherwise(exit) => {
                    wrong.push(format!("{}: {exit:?}", case.text()));
                    break;
                }
            };
            let really = host.run(case.at, &mut real);
            compared += 1;
            traps += u32::from(really.is_some());
            if trapped != really {
                wrong.push(format!(
                    "{}: with {control:x}, {trapped:x?}, not {really:x?}",
                    case.text()
                ));
                break;
            }
            let mxcsr = |regs: &Regs| Cursor::new(&regs.fp[24..]).take::<u32>().unwrap();
            if really.is_some() {
                // There is always a trap when there must be one. But two flags aren't always right then (#4593):
                // - The number is too large, or too small. Was it inexact as well? The CPU answers that for the number
                //   as it would have been. The engine lets the host compute without a trap, which changes the number.
                // - DPPS and DPPD compute in steps, and stop at the first that traps. The engine doesn't know the steps.
                let (inexact, range) = (1 << 5, 0b11 << 3);
                let steps = matches!(
                    case.insn.mnemonic(),
                    Mnemonic::Dpps | Mnemonic::Dppd | Mnemonic::Vdpps | Mnemonic::Vdppd
                );
                let ignore = if steps {
                    0x3f
                } else if mxcsr(&real) & !(control >> 7) & range != 0 {
                    inexact
                } else {
                    0
                };
                soft.fp[24] = soft.fp[24] & !ignore | real.fp[24] & ignore;
            }
            if let Some(text) = differences(case, (&soft, &data), (&real, &data)) {
                let (a, b) = (mxcsr(&soft), mxcsr(&real));
                let text =
                    format!("{text} MXCSR was {control:x} and is {a:x}, not {b:x}; {really:x?}");
                wrong.push(text);
                break;
            }
        }
    }
    println!(
        "{} cases, {compared} runs with {traps} traps, {refused} refused",
        all.len()
    );
    assert!(
        wrong.is_empty(),
        "{} are wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

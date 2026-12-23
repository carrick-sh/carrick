//! Every kind of instruction on the engine and on this host's own CPU. Both start with the same registers and the same
//! memory, at the same addresses, and must end alike. There are two tests.
//!
//! - **Every size.** A prefix can change the size of the operand (`66`), of the address (`67`), or of both. Whoever takes
//!   one of them for fixed shows up here.
//! - **Hard numbers,** for SSE and AVX: infinite, too small to be normal, or none at all. And the program may want a trap
//!   for some of what goes wrong with them.
//!
//! What they leave out: `DIV` and `IDIV`, because most of their operands are faults. AVX with an operand in memory, which
//! `softcpu_level0` compares. And whatever ends a block, but for the branches that count and the state of the x87.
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

/// Both have the same 4 MiB here: code in the first half, data in the second. An address of 32 bits reaches it.
const BASE: u64 = 0x5000_0000;
const DATA: u64 = BASE + (2 << 20);
const DATA_LEN: usize = 0x1_0000;
/// Where the operand lies in it.
const OPERAND: usize = 0x2000;
/// The same as a whole address, for the forms that have one in them.
const ABSOLUTE: u64 = DATA + OPERAND as u64;
/// What the host's CPU needs besides: see [`Native`].
const NATIVE: u64 = DATA + 0x2_0000;
const WINDOW: usize = 4 << 20;
/// Each case has its own place in the code, so nothing that has run is ever changed.
const SLOT: u64 = 48;

/// Registers and memory, before and after.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Regs {
    gpr: [u64; 16],
    flags: u64,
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
    host: [u64; 3],
    entry: u64,
    back: u64,
    /// A signal came.
    trapped: bool,
}

const fn at(offset: usize) -> u64 {
    NATIVE + offset as u64
}
const GPR: u64 = at(offset_of!(Native, regs) + offset_of!(Regs, gpr));
const FLAGS: u64 = at(offset_of!(Native, regs) + offset_of!(Regs, flags));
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
        Host {
            // SAFETY: it stays mapped until `drop`, `at` lends no part for longer, and nobody has a reference to it.
            window: unsafe { Racy::new(NonNull::new(window.cast()).unwrap(), WINDOW) },
            _one: one,
        }
    }
    fn at(&self, at: u64, len: usize) -> Racy<'_> {
        self.window.part((at - BASE) as usize, len).unwrap()
    }
    /// Runs the code at `entry`, which ends with a jump through [`BACK`]. Says whether it ended before, in a trap.
    fn run(&self, entry: u64, regs: &mut Regs) -> bool {
        let native = NATIVE as *mut Native;
        // SAFETY: it lies in the window, and so does every address that the code gets. The code returns here with
        // whatever registers it likes, and this puts the host's back. While it runs there are no signals.
        unsafe {
            (*native).regs = *regs;
            (*native).entry = entry;
            (*native).trapped = false;
            asm!(
                "mov [{host}], rsp",
                "mov [{host} + 8], rbx",
                "mov [{host} + 16], rbp",
                "lea rax, [rip + 2f]",
                "mov [{back}], rax",
                "fxsave64 [{host_fp}]",
                "fxrstor64 [{fp}]",
                ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
                "vinsertf128 ymm\\i, ymm\\i, [{high} + 16 * \\i], 1",
                ".endr",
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
                gpr = const GPR,
                entry = const ENTRY,
                out("rax") _, out("rcx") _, out("rdx") _, out("rsi") _, out("rdi") _,
                out("r8") _, out("r9") _, out("r10") _, out("r11") _,
                out("r12") _, out("r13") _, out("r14") _, out("r15") _,
            );
            *regs = (*native).regs;
            (*native).trapped
        }
    }
}

const PML4: u64 = 0x1000;
/// Where the window lies in the guest's RAM.
const FRAME: u64 = 4 << 20;
const RAM: u64 = 8 << 20;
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
        for big in 0..2 {
            let entry = 0x3000 + (((BASE >> 21) & 0x1ff) + big) * 8;
            put(entry, (FRAME + (big << 21)) | 1 << 7 | 7);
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
        std::array::from_fn(|_| self.next() as u8)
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

/// Every kind of instruction, in every size: with registers, and with memory at `[RBX]`, at `[RBX+RDX-0x78]`, on the
/// stack, at an address of its own, and at a distance from itself.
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
    (all.into_values().enumerate())
        .filter(|(_, (insn, _))| wanted(insn))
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
    use Mnemonic::*;
    if insn.is_invalid() || insn.encoding() != EncodingKind::Legacy {
        return false;
    }
    if matches!(insn.mnemonic(), Div | Idiv) {
        return false;
    }
    true
}
/// Can both run it, and can we compare what they did?
fn comparable(case: &Case) -> bool {
    match classify(&case.bytes, 0).unwrap().class {
        // The engine refuses it, and must say so.
        InsnClass::Body | InsnClass::InvalidOpcode => true,
        // With `66`, AMD's CPUs jump to an address of 16 bits, and Intel's don't. The engine is one of Intel's.
        InsnClass::ControlFlow(CflowKind::ConditionalBranch { .. }) => !case.bytes.contains(&0x66),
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

/// What both begin with. `None` if this instruction would reach out of the data.
fn start(case: &Case, random: &mut Random) -> Option<(Regs, Box<Data>)> {
    let insn = &case.insn;
    let mut data = Box::new(random.bytes::<DATA_LEN>());
    let mut regs = Regs {
        gpr: std::array::from_fn(|_| random.next()),
        flags: 0x202 | random.next() & 0xcd5,
        unused: 0,
        fp: [0; 512],
        high: random.bytes(),
    };
    // Everything that is an address by itself points into the data.
    for (i, r) in [reg::RBX, reg::RSP, reg::RBP, reg::RSI, reg::RDI]
        .into_iter()
        .enumerate()
    {
        regs.gpr[r] = DATA + OPERAND as u64 * (i as u64 + 1);
    }
    let counts =
        insn.is_string_instruction() || insn.is_loop() || insn.is_loopcc() || insn.is_jcx_short();
    if counts {
        // 0 and 1 are where it matters, with something above them or without.
        regs.gpr[reg::RCX] = (random.next() % 4) | ((random.next() % 2 * random.next()) << 32);
        if insn.is_string_instruction() {
            regs.gpr[reg::RCX] &= 3;
        }
    }
    if matches!(
        insn.mnemonic(),
        Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc
    ) {
        // It counts bits from the operand's address on, as far as the register says.
        for r in 0..16 {
            if insn.op1_kind() == OpKind::Register && ![reg::RBX, reg::RSP].contains(&r) {
                regs.gpr[r] &= 0xff;
            }
        }
    }
    let value = |regs: &Regs, r: Register| {
        let whole = carrick_soft_x86::gpr_index(r).map_or(0, |i| regs.gpr[i]);
        whole & (u64::MAX >> (64 - 8 * r.size().max(1)))
    };
    // Base, index and displacement make the address together, and it may wrap around.
    let rest = value(&regs, insn.memory_index()).wrapping_add(insn.memory_displacement64());
    regs.gpr[reg::RBX] = regs.gpr[reg::RBX].wrapping_sub(rest);
    let mut factory = InstructionInfoFactory::new();
    let memory = factory.info(insn).used_memory();
    // An address of 32 bits doesn't look at the rest of the register.
    if memory.iter().any(|m| m.address_size() == CodeSize::Code32) {
        for r in [reg::RBX, reg::RSI, reg::RDI] {
            regs.gpr[r] = regs.gpr[r] & 0xffff_ffff | random.next() << 32;
        }
    }
    if matches!(insn.mnemonic(), Mnemonic::Popf | Mnemonic::Popfq) {
        // Not those that stop the program: TF, NT and AC.
        let top = (regs.gpr[reg::RSP] - DATA) as usize;
        data[top + 1] &= !0x41;
        data[top + 2] &= !4;
    }
    regs.fp[..2].copy_from_slice(bytes_of(&0x37fu16));
    regs.fp[4] = random.next() as u8;
    regs.fp[24..28].copy_from_slice(bytes_of(&0x1f80u32));
    for register in 0..8 {
        let at = 32 + register * 16;
        regs.fp[at..at + 8].copy_from_slice(bytes_of(&(random.next() | 1 << 63)));
        regs.fp[at + 8..at + 10].copy_from_slice(bytes_of(&(0x3ff0 + random.next() as u16 % 32)));
    }
    regs.fp[160..416].copy_from_slice(&random.bytes::<256>());
    let used = |memory: &&UsedMemory| memory.access() != OpAccess::NoMemAccess;
    let inside = memory.iter().filter(used).all(|memory| {
        let from = memory.virtual_address(0, |r, _, _| Some(value(&regs, r)));
        let inside = DATA + 0x400..DATA + DATA_LEN as u64 - 0x400;
        from.is_some_and(|from| inside.contains(&from))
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
    /// Nobody promised it.
    Undefined,
    /// `#XM`: a floating-point exception that the program wants to know of.
    Trapped,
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
            SoftCpuExit::Exception(e) if e.vector == X86ExceptionVector::InvalidOpcode => {
                break Ended::Undefined;
            }
            SoftCpuExit::Exception(e) if e.vector == X86ExceptionVector::SimdFloatingPoint => {
                break Ended::Trapped;
            }
            other @ (SoftCpuExit::Hlt { .. }
            | SoftCpuExit::Sensitive { .. }
            | SoftCpuExit::Exception(_)
            | SoftCpuExit::SoftwareInterrupt { .. }) => break Ended::Otherwise(other),
        }
    };
    let ctx = cpu.context();
    regs.gpr = ctx.gpr;
    regs.flags = ctx.rflags;
    regs.fp = ctx.fxsave.0;
    regs.high = ctx.ymm_hi128;
    ended
}

/// How the two differ, if they do.
fn differences(case: &Case, soft: (&Regs, &Data), real: (&Regs, &Data)) -> Option<String> {
    let mut text = String::new();
    for (i, (a, b)) in soft.0.gpr.iter().zip(&real.0.gpr).enumerate() {
        if a != b {
            write!(text, " r{i} is {a:x}, not {b:x};").unwrap();
        }
    }
    let flags = defined(&case.insn);
    let (a, b) = (soft.0.flags & flags, real.0.flags & flags);
    if a != b {
        write!(text, " the flags are {a:x}, not {b:x};").unwrap();
    }
    // Where the last x87 instruction and its operand were, a CPU may keep or not.
    for part in [0..6, 24..28, 32..416] {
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
    if let Some(i) = (0..DATA_LEN).find(|&i| soft.1[i] != real.1[i]) {
        write!(text, " data+{i:x} is {:x}, not {:x};", soft.1[i], real.1[i]).unwrap();
    }
    (!text.is_empty()).then(|| format!("{}:{text}", case.text()))
}

/// Puts the code of every case where both find it.
fn load(all: &[Case], host: &Host, guest: &Guest) {
    for case in all {
        assert!(case.at + SLOT <= DATA, "too much code");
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
    let mut cpu = SoftCpu::new(&guest.extents).unwrap();
    cpu.context_mut().cr3 = PML4;
    let mut random = Random(0x853c_49e6_748f_ea9b);
    let (mut compared, mut lacking, mut undefined) = (0, 0, 0);
    let mut wrong = Vec::new();
    for case in &all {
        let mut ran = false;
        for _ in 0..4 {
            let Some((regs, data)) = start(case, &mut random) else {
                continue;
            };
            let mut soft = regs;
            guest.at(DATA, DATA_LEN).copy_from(&*data);
            ran = true;
            match run(&mut cpu, &mut guest, case, &mut soft) {
                Ended::Done => {}
                Ended::Lacks => {
                    lacking += 1;
                    break;
                }
                Ended::Undefined => {
                    undefined += 1;
                    break;
                }
                exit @ (Ended::Trapped | Ended::Otherwise(_)) => {
                    wrong.push(format!("{}: {exit:?}", case.text()));
                    break;
                }
            }
            let mut real = regs;
            host.at(DATA, DATA_LEN).copy_from(&*data);
            host.run(case.at, &mut real);
            compared += 1;
            let (mut ours, mut theirs) = (data.clone(), data);
            guest.at(DATA, DATA_LEN).copy_to(&mut *ours);
            host.at(DATA, DATA_LEN).copy_to(&mut *theirs);
            if matches!(case.insn.mnemonic(), Mnemonic::Fxsave | Mnemonic::Fxsave64) {
                // Which bits of MXCSR there are: the engine doesn't have "denormals are zero" yet (N11 of #4561).
                // And what is behind the last register. That is reserved, and this CPU leaves it alone.
                let on_stack = [Register::RSP, Register::ESP].contains(&case.insn.memory_base());
                let area = if on_stack {
                    (regs.gpr[reg::RSP] - DATA) as usize + 0x10
                } else {
                    OPERAND
                };
                for part in [28..32, 416..464] {
                    let part = area + part.start..area + part.end;
                    theirs[part.clone()].copy_from_slice(&ours[part]);
                }
            }
            if let Some(text) = differences(case, (&soft, &ours), (&real, &theirs)) {
                wrong.push(text);
                break;
            }
        }
        if !ran {
            wrong.push(format!("{}: it never ran", case.text()));
        }
    }
    println!(
        "{} cases, {compared} runs. {lacking} lacking, {undefined} undefined",
        all.len()
    );
    assert!(
        wrong.is_empty(),
        "{} are wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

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

/// `#XM` arrives as this. It goes on where the code would have jumped to.
extern "C" fn floating_point(_: i32, _: *mut libc::siginfo_t, context: *mut libc::c_void) {
    // SAFETY: the kernel's promise, and `Host::run` has written `back`.
    unsafe {
        let native = NATIVE as *mut Native;
        let context = context.cast::<libc::ucontext_t>();
        (*context).uc_mcontext.gregs[libc::REG_RIP as usize] = (*native).back as i64;
        (*native).trapped = true;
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
    // SAFETY: `floating_point` fits these flags, and only one test uses the signal.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = floating_point as *const () as usize;
        action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
        assert_eq!(
            libc::sigaction(libc::SIGFPE, &action, std::ptr::null_mut()),
            0
        );
    }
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
                unused: 0,
                fp: [0; 512],
                high: [0; 256],
            };
            fill(&mut regs.fp[160..416]);
            fill(&mut regs.high);
            regs.gpr = std::array::from_fn(|_| random.next());
            regs.fp[..2].copy_from_slice(bytes_of(&0x37fu16));
            // Everything but bit 6, "denormals are zero": the engine doesn't have it yet (N11 of #4561).
            let control = random.next() as u32 & 0xffbf
                | if random.next().is_multiple_of(4) {
                    0x1f80
                } else {
                    0
                };
            regs.fp[24..28].copy_from_slice(bytes_of(&control));
            let (mut soft, mut real) = (regs, regs);
            let ended = run(&mut cpu, &mut guest, case, &mut soft);
            let trapped = match ended {
                Ended::Done => false,
                Ended::Trapped => true,
                Ended::Lacks | Ended::Undefined => {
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
            traps += u32::from(really);
            if trapped != really {
                wrong.push(format!(
                    "{}: with {control:x}, a trap is {trapped}, not {really}",
                    case.text()
                ));
                break;
            }
            let mxcsr = |regs: &Regs| Cursor::new(&regs.fp[24..]).take::<u32>().unwrap();
            if really {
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
                    format!("{text} MXCSR was {control:x} and is {a:x}, not {b:x}; trap {really}");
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

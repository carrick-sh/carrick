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
//! - `MOVBE` with both a `66` prefix and `REX.W` ([`is_movbe_66_rexw`], #5077), only on a host where the real CPU fails
//!   the two startup probes ([`Host::movbe_66_rexw_quirk`]). On one cloud machine with a Skylake-SP Xeon stepping 3 (cause
//!   unknown — CPU or hypervisor), a dead segment prefix switches off `FS:`/`GS:` (or `[RSP]`'s `SS:`) and a cross-page
//!   store leaves partial bytes behind before faulting. Everywhere else these cases stay in the comparison; the soft CPU
//!   is also checked directly on those encodings.
//! - An address that is canonical only after FS or GS is added. The manual allows it, and AMD's CPUs give `#GP`.
//! - The flags after a fault in the middle of `REPE CMPS` and its like. The manual has those from before the instruction,
//!   and so does the engine. AMD's CPUs give those of the last comparison.
//!
//! **Two CPUs may differ.** For three kinds of stores where the page is missing there is a second answer that passes. It must
//! be that answer in full, and the engine must have undone everything and named the right page:
//!
//! - [`number_came_first`]: the manual leaves open which of two faults comes first.
//! - [`a_quadword_came_first`]: the manual lets a CPU store ten bytes in two pieces, and the first one may stay.
//! - [`top_came_first`]: some of Intel's CPUs don't do what the manual says. This one passes only on a CPU of Intel's.
//!
//! A third test makes the answers that this CPU doesn't give, and a fourth one goes to all places where they matter for the x87.
//!
//! **One more is only about addresses that are none,** and which of two faults they raise. It also has the jumps, the calls
//! and some of AVX.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use carrick_machine::GuestRam;
use carrick_soft_x86::{
    CflowKind, ExtentRecord, ExtentTable, FrameGpa, InsnClass, LinearPlacement, OwnerGeneration,
    RootGpa, SensitiveOp, SoftCpu, SoftCpuExit, SoftMmuMemory, SoftVcpuSeat, X86ExceptionVector,
    classify, reg,
};
use carrick_wire::{Cursor, Gpa, Racy, bytes_of};
use iced_x86::{
    Code, CodeSize, Decoder, DecoderOptions, EncodingKind, Instruction, InstructionInfoFactory,
    Mnemonic, OpAccess, OpKind, Register, RflagsBits, UsedMemory,
};
use std::{
    arch::asm,
    collections::BTreeMap,
    fmt::Write as _,
    mem::offset_of,
    ptr::NonNull,
    sync::{Mutex, MutexGuard, OnceLock, PoisonError},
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
    /// Asks this host's real CPU once whether it exhibits either #5077 difference on `MOVBE` with `66` and `REX.W`.
    /// Only the real CPU is queried, so a mistake in the soft CPU cannot switch off the comparison.
    fn movbe_66_rexw_quirk(&self) -> Movbe66RexwQuirk {
        static QUIRK: OnceLock<Movbe66RexwQuirk> = OnceLock::new();
        *QUIRK.get_or_init(|| self.probe_movbe_66_rexw())
    }
    fn probe_movbe_66_rexw(&self) -> Movbe66RexwQuirk {
        let install = |at: u64, bytes: &[u8]| {
            let mut code = bytes.to_vec();
            code.extend([0xff, 0x24, 0x25]);
            code.extend(bytes_of(&(BACK as u32)));
            self.at(at, code.len()).copy_from(&code);
        };
        let mut base_regs = Regs {
            gpr: [0; 16],
            flags: 0x202,
            fs: 0,
            gs: 0,
            unused: 0,
            fp: [0; 512],
            high: [0; 256],
        };
        base_regs.fp[..2].copy_from_slice(bytes_of(&0x37fu16));
        base_regs.fp[24..28].copy_from_slice(bytes_of(&0x1f80u32));

        // Probe 1: does `64 36 66 48 0f 38 f0 03` (`fs: ss: 66 REX.W movbe rax, [rbx]`) read `[rbx]` instead of `[fs:rbx]`?
        install(BASE, &[0x64, 0x36, 0x66, 0x48, 0x0f, 0x38, 0xf0, 0x03]);
        let at_rbx = DATA + OPERAND as u64;
        let at_fs = DATA + OPERAND as u64 + 0x100;
        self.at(at_rbx, 8)
            .copy_from(bytes_of(&0x1122_3344_5566_7788u64));
        self.at(at_fs, 8)
            .copy_from(bytes_of(&0x0102_0304_0506_0708u64));
        let mut regs = base_regs;
        regs.gpr[reg::RBX] = at_rbx;
        regs.fs = 0x100;
        let fault = self.run(BASE, &mut regs);
        let fs_dropped = match fault {
            None if regs.gpr[reg::RAX] == 0x0807_0605_0403_0201 => false,
            None if regs.gpr[reg::RAX] == 0x8877_6655_4433_2211 => true,
            Some(Fault { vector: 6, .. }) => false,
            other => panic!(
                "unexpected result from #5077 probe 1 on {}: fault={other:x?}, rax={:#x}",
                cpu_name(),
                regs.gpr[reg::RAX]
            ),
        };

        // Probe 2: does `66 48 0f 38 f1 03` (`66 REX.W movbe [rbx], rax`) across the end of the last page leave bytes behind?
        install(BASE + SLOT, &[0x66, 0x48, 0x0f, 0x38, 0xf1, 0x03]);
        // SAFETY: `HOLE` is inside `self`'s window; we restore initial permissions immediately after the probe.
        let set = unsafe { libc::mprotect(HOLE as *mut _, PAGE as usize, libc::PROT_NONE) };
        assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
        let sentinel = [0x5au8; 8];
        self.at(HOLE - 8, 8).copy_from(&sentinel);
        let mut regs = base_regs;
        regs.gpr[reg::RBX] = HOLE - 7;
        regs.gpr[reg::RAX] = 0x0123_4567_89ab_cdef;
        let fault = self.run(BASE + SLOT, &mut regs);
        let mut after = [0u8; 8];
        self.at(HOLE - 8, 8).copy_to(&mut after);
        // SAFETY: restoring the initial mapping permissions of `HOLE` set in `Host::new`.
        let restore = unsafe {
            libc::mprotect(
                HOLE as *mut _,
                PAGE as usize,
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            )
        };
        assert_eq!(restore, 0, "{}", std::io::Error::last_os_error());
        let partial_store = match fault {
            Some(Fault {
                vector: 14,
                cr2: Some(HOLE),
                ..
            }) => after != sentinel,
            Some(Fault { vector: 6, .. }) => false,
            other => panic!(
                "unexpected result from #5077 probe 2 on {}: fault={other:x?}, after={after:02x?}",
                cpu_name()
            ),
        };

        // Leave the window clean (all zeros) for callers that rely on fresh anonymous memory.
        self.at(BASE, 2 * SLOT as usize)
            .copy_from(&[0u8; 2 * SLOT as usize]);
        for at in [at_rbx, at_fs, HOLE - 8] {
            self.at(at, 8).copy_from(&[0u8; 8]);
        }

        Movbe66RexwQuirk {
            fs_dropped,
            partial_store,
        }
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
                // Touch the read-only page immediately before entering the guest instruction so a
                // forbidden write to `FIXED` sees `P=1` (error 7) rather than `P=0` (error 6) if
                // the kernel swapped it out, discarded its PTE, or marked it for NUMA balancing.
                "mov al, byte ptr [{fixed}]",
                "mov rax, [{gpr}]",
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
                fixed = const FIXED,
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
    /// The numbers of one case. They hang on nothing but its bytes. So if a CPU differs in one case, or somebody adds one, all
    /// others keep theirs, and one run shows every difference.
    fn of(case: &Case) -> Random {
        let mut random = Random(0x853c_49e6_748f_ea9b);
        for &byte in &case.bytes {
            random.0 ^= u64::from(byte) + 1;
            // Zero would stay zero.
            random.0 = random.next().max(1);
        }
        random
    }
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
        // The same kind may come with several prefixes, or with memory and without. And each level of `ENTER` reads once more.
        let prefix = |p: u8| bytes[..bytes.len().min(4)].contains(&p);
        let nested = insn.mnemonic() == Mnemonic::Enter;
        let form = (
            insn.code(),
            prefix(0x66),
            prefix(0x67),
            prefix(0x48),
            insn.op_kinds().any(|k| k == OpKind::Memory),
            insn.memory_base(),
            insn.memory_index(),
            nested.then(|| insn.immediate8_2nd()),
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
/// Whether this host's real CPU differs from the manuals on `MOVBE` with both `66` and `REX.W` (#5077).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Movbe66RexwQuirk {
    /// `64 36 66 48 0f 38 f0 03` read from `[rbx]` instead of `[fs:rbx]`.
    fs_dropped: bool,
    /// `66 48 0f 38 f1 03` crossing into `HOLE` left partial bytes behind before `#PF`.
    partial_store: bool,
}
impl Movbe66RexwQuirk {
    fn any(self) -> bool {
        self.fs_dropped || self.partial_store
    }
    fn note(self, skipped: usize) -> String {
        if !self.any() {
            assert_eq!(
                skipped, 0,
                "left out MOVBE cases on a host without #5077 quirk"
            );
            return String::new();
        }
        format!(
            " (left out {skipped} 66+REX.W MOVBE cases: host differs per #5077, fs_dropped={}, partial_store={})",
            self.fs_dropped, self.partial_store
        )
    }
}

/// `MOVBE` with both a `66` prefix and `REX.W` (`66` + `48..=4f` + `0f 38 f0/f1`).
///
/// On one cloud machine with a Skylake-SP Xeon stepping 3 (cause unknown — CPU or hypervisor), a dead legacy segment
/// prefix (`26`/`2e`/`36`/`3e`) behind `FS:`/`GS:` switches off `FS:`/`GS:` (or `[RSP]`'s `SS:`), and a store that
/// crosses into a missing page leaves its first bytes behind before faulting (#5077). The soft CPU follows the manuals,
/// so the real-CPU comparison leaves these encodings out only on hosts where [`Host::movbe_66_rexw_quirk`] detects
/// that difference.
fn is_movbe_66_rexw(case: &Case) -> bool {
    let prefixes = &case.bytes[..case.bytes.len() - opcode(&case.bytes).len()];
    matches!(case.insn.code(), Code::Movbe_r64_m64 | Code::Movbe_m64_r64)
        && prefixes.contains(&0x66)
}

/// Can both run it, and can we compare what they did?
fn comparable_case(case: &Case) -> bool {
    // Where this AMD CPU isn't as Intel's manual says, and the engine is one of Intel's:
    let amd = match opcode(&case.bytes) {
        // `LOCK VERW` with memory is `#GP`, and `LOCK MOV CR0` is `MOV CR8`. Both should be `#UD`.
        [0x0f, 0x00, modrm, ..] => case.insn.is_invalid() && modrm >> 3 & 7 == 5,
        [0x0f, 0x20 | 0x22, modrm, ..] => case.insn.is_invalid() && modrm >> 3 & 7 == 0,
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

/// Keeps only cases that both CPUs can run and compare. When `skip_movbe_66_rexw` is true (only on a host where
/// [`Host::movbe_66_rexw_quirk`] detects a #5077 difference), also leaves out [`is_movbe_66_rexw`] and returns how many
/// cases were left out.
fn comparable(all: Vec<Case>, skip_movbe_66_rexw: bool) -> (Vec<Case>, usize) {
    let mut movbe_skipped = 0usize;
    let kept = all
        .into_iter()
        .filter(|case| {
            if !comparable_case(case) {
                return false;
            }
            if skip_movbe_66_rexw && is_movbe_66_rexw(case) {
                movbe_skipped += 1;
                return false;
            }
            true
        })
        .collect();
    (kept, movbe_skipped)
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

/// Who made the CPU at hand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Maker {
    Intel,
    Other,
}
impl Maker {
    fn of_this_cpu() -> Maker {
        let name = std::arch::x86_64::__cpuid(0);
        let name = [name.ebx, name.edx, name.ecx];
        match bytes_of(&name) == b"GenuineIntel" {
            true => Maker::Intel,
            false => Maker::Other,
        }
    }
}

/// The fault that this must end with, if it stores to one of the two pages that nobody may write. It names the first byte
/// there. One page is gone, and one is only to be read.
fn refused(case: &Case, before: &Regs) -> Option<Fault> {
    let mut factory = InstructionInfoFactory::new();
    let memory = factory.info(&case.insn).used_memory();
    let written = |m: &&UsedMemory| matches!(m.access(), OpAccess::Write | OpAccess::ReadWrite);
    let mut bytes = memory.iter().filter(written).flat_map(|m| {
        let from = m.virtual_address(0, |r, _, _| Some(value(before, r)));
        from.unwrap()..from.unwrap() + m.memory_size().size() as u64
    });
    bytes.find_map(|at| {
        let error = match at & !(PAGE - 1) {
            HOLE => 6,
            FIXED => 7,
            _ => return None,
        };
        Some(Fault {
            vector: 14,
            error,
            cr2: Some(at),
            rip: case.at,
        })
    })
}

/// Is everything as it was before? `FXSAVE` also writes which bits MXCSR has. That is no state.
fn is_undone(after: &Regs, before: &Regs) -> bool {
    let mut after = *after;
    after.fp[28..32].copy_from_slice(&before.fp[28..32]);
    after == *before
}

/// Which of the x87's registers is ST0. MM0 is always the first one, wherever ST0 is.
fn top(regs: &Regs) -> usize {
    usize::from(regs.fp[3] >> 3 & 7)
}
/// `FXSAVE`'s image begins with the control word, the status word and the tags.
fn x87_words(regs: &Regs) -> [u16; 3] {
    Cursor::new(&regs.fp).take().unwrap()
}

/// What an x87 instruction does with its number where there is room for it. The host says so.
enum WithRoom {
    /// The program wants to hear of the number: it's too large or too small, or there is none. So it isn't stored, and an
    /// exception waits.
    Waits(Box<Regs>),
    /// It stores this, and maybe less than ten bytes of it.
    Stores([u8; 10]),
}
impl WithRoom {
    fn of(case: &Case, before: &Regs, host: &Host) -> Option<WithRoom> {
        // Not "inexact": that number is stored.
        const NOT_STORED: u16 = 0x1f;
        let stores_a_number = matches!(
            case.insn.mnemonic(),
            Mnemonic::Fst
                | Mnemonic::Fstp
                | Mnemonic::Fist
                | Mnemonic::Fistp
                | Mnemonic::Fisttp
                | Mnemonic::Fbstp
        );
        let base = carrick_soft_x86::gpr_index(case.insn.memory_base());
        let base = base.filter(|_| stores_a_number)?;
        let at = (case.insn).virtual_address(0, 0, |r, _, _| Some(value(before, r)))?;
        let mut regs = *before;
        regs.gpr[base] = regs.gpr[base].wrapping_add(ABSOLUTE.wrapping_sub(at));
        if host.run(case.at, &mut regs).is_some() {
            // An exception has waited already, and that one is heard of first.
            return None;
        }
        regs.gpr[base] = before.gpr[base];
        let [control, status, _] = x87_words(&regs);
        if status & !control & NOT_STORED != 0 {
            return Some(WithRoom::Waits(Box::new(regs)));
        }
        let mut stored = [0; 10];
        host.at(ABSOLUTE, 10).copy_to(&mut stored);
        Some(WithRoom::Stores(stored))
    }
}

/// An x87 instruction should store a number, but the program wants to hear of it, so nothing is stored. And nothing can be,
/// because of the page. Volume 3A, 7.9, leaves open which of the two comes first. AMD's CPUs look at the page, and so does the
/// engine. Intel's (seen on four kinds of Xeons, #4681) look at the number, and then never ask for the page. So they leave
/// behind what they leave anywhere else.
fn number_came_first(before: (&Regs, &Data), with_room: Option<&WithRoom>) -> Option<After> {
    let Some(WithRoom::Waits(regs)) = with_room else {
        return None;
    };
    Some(After {
        fault: None,
        regs: **regs,
        data: Box::new(*before.1),
    })
}

/// An MMX instruction makes the x87's first register ST0, and says that all of them are in use (volume 3A, 15.2). If it ends
/// with a fault, that must not have happened: the CPU goes back to the state from before (volume 3A, 7.5, and AMD's volume 2,
/// 8.1.3). AMD's CPUs do that, and the engine does.
///
/// **Intel's don't.** Where an MMX register should go to a page that is missing, all the Xeons that we got (#4681) raised the
/// right fault, but had made the first register ST0 already. They hadn't touched the tags. That isn't right, and this is what
/// they leave behind.
fn top_came_first(case: &Case, before: (&Regs, &Data), fault: Fault, by: Maker) -> Option<After> {
    let stores_mmx = case.insn.mnemonic() == Mnemonic::Movq && case.insn.op1_register().is_mm();
    let from = top(before.0);
    if !stores_mmx || from == 0 || by != Maker::Intel {
        return None;
    }
    let mut regs = *before.0;
    regs.fp[3] &= !(7 << 3);
    // The registers stay where they are. The image begins with ST0.
    regs.fp[32..160].rotate_right(16 * from);
    Some(After {
        fault: Some(fault),
        regs,
        data: Box::new(*before.1),
    })
}

/// Ten bytes are more than the CPU stores at once. If they reach into a page that is missing, there is a fault, but the first
/// quadword may be in memory by then. Volume 3A, 11.1.1, says so of all x87 and SSE instructions that store more than a quadword.
/// Intel's CPUs (the same) leave the quadword there if all of it is on the good page. AMD's leave nothing, and the engine
/// doesn't either.
fn a_quadword_came_first(
    case: &Case,
    before: (&Regs, &Data),
    fault: Fault,
    with_room: Option<&WithRoom>,
) -> Option<After> {
    let Some(WithRoom::Stores(whole)) = with_room else {
        return None;
    };
    let at = (case.insn).virtual_address(0, 0, |r, _, _| Some(value(before.0, r)))?;
    let mut data = Box::new(*before.1);
    let first = data
        .get_mut(at.wrapping_sub(DATA) as usize..)?
        .get_mut(..8)?;
    first.copy_from_slice(&whole[..8]);
    Some(After {
        fault: Some(fault),
        regs: *before.0,
        data,
    })
}
/// `MOVSXD` to 16 bits takes two bytes from memory, and that's what the engine reads. **AMD's CPUs read four.** So they raise
/// a page fault if one of the two behind the operand is on a page that is missing, and leave everything as it was. Nothing
/// else differs.
fn read_two_more(
    case: &Case,
    before: (&Regs, &Data),
    soft: &After,
    real: &After,
    by: Maker,
) -> bool {
    if case.insn.code() != Code::Movsxd_r16_rm16 || by == Maker::Intel || soft.fault.is_some() {
        return false;
    }
    let at = (case.insn).virtual_address(1, 0, |r, _, _| Some(value(before.0, r)));
    let fault = Fault {
        vector: 14,
        error: 4,
        cr2: Some(HOLE),
        rip: case.at,
    };
    at.is_some_and(|at| at + 2 <= HOLE && HOLE < at + 4)
        && real.fault == Some(fault)
        && is_undone(&real.regs, before.0)
        && *real.data == *before.1
}
fn stores_ten_bytes(case: &Case) -> bool {
    matches!(case.insn.mnemonic(), Mnemonic::Fstp | Mnemonic::Fbstp)
        && case.insn.memory_size().size() == 10
}

/// Did the CPU give the engine's answer, or the other one that passes?
#[derive(Debug, PartialEq, Eq)]
enum Alike {
    Yes,
    Otherwise,
}

/// How the engine and the real CPU differ, if that isn't one of the differences that we know. Both began with the same. For
/// `with_room` see [`WithRoom`].
fn compare(
    case: &Case,
    before: (&Regs, &Data),
    soft: After,
    mut real: After,
    by: Maker,
    with_room: Option<&WithRoom>,
) -> Result<Alike, String> {
    let mnemonic = case.insn.mnemonic();
    let masked = mnemonic == Mnemonic::Maskmovdqu;
    if masked && soft.fault.is_none() && real.fault.is_some() {
        // A CPU may look at a page although the mask leaves it out.
        return Ok(Alike::Otherwise);
    }
    if read_two_more(case, before, &soft, &real, by) {
        return Ok(Alike::Otherwise);
    }
    // If the engine has the right fault and has undone everything, there may be a second answer. Otherwise there is only one.
    let refused = refused(case, before.0).filter(|&fault| soft.fault == Some(fault));
    let undone = is_undone(&soft.regs, before.0) && *soft.data == *before.1;
    if refused.is_some() && stores_ten_bytes(case) && !undone {
        // Also where this CPU leaves the same part.
        return Err(format!("{}: the engine left something", case.text()));
    }
    if let Some(fault) = refused.filter(|_| undone) {
        let others = [
            number_came_first(before, with_room),
            top_came_first(case, before, fault, by),
            a_quadword_came_first(case, before, fault, with_room),
        ];
        let known = others.iter().flatten().any(|other| {
            let (other_state, state) = ((&other.regs, &*other.data), (&real.regs, &*real.data));
            other.fault == real.fault && differences(case, other_state, state).is_none()
        });
        if known {
            return Ok(Alike::Otherwise);
        }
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
    match differences(case, (&soft.regs, &soft.data), (&real.regs, &real.data)) {
        None => Ok(Alike::Yes),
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
    let (a, b) = (x87_words(soft.0), x87_words(real.0));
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
    let quirk = host.movbe_66_rexw_quirk();
    let (all, movbe_skipped) = comparable(cases(), quirk.any());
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
    let (mut compared, mut lacking, mut undefined, mut otherwise) = (0, 0, 0, 0);
    let maker = Maker::of_this_cpu();
    let mut faults = BTreeMap::new();
    let mut wrong = Vec::new();
    for case in &all {
        let mut ran = false;
        let mut random = Random::of(case);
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
            let with_room = WithRoom::of(case, &regs, &host);
            let before = (&regs, &*data);
            match compare(case, before, ours, theirs, maker, with_room.as_ref()) {
                Ok(Alike::Yes) => {}
                Ok(Alike::Otherwise) => otherwise += 1,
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
    let note = quirk.note(movbe_skipped);
    let told = format!(
        "every_size on {}: {} cases, {compared} runs. {lacking} lacking, {undefined} undefined, {otherwise} otherwise. Faults: \
         {faults:?}{note}\n",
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

/// Each x87 instruction that stores a number, with every kind of number, for a program that wants to hear of all exceptions, of
/// one or of none, at every place where a page ends. `every_size` seldom gets there, and never with a number that is too large.
#[test]
fn an_x87_number_goes_nowhere_or_all_the_way() {
    let host = Host::new();
    let mut guest = Guest::new();
    // `FST`, `FSTP`, `FIST`, `FISTP`, `FISTTP` and `FBSTP` in all their sizes, to `[RBX]`.
    let all = [
        [0xd9, 0x13],
        [0xdd, 0x13],
        [0xd9, 0x1b],
        [0xdd, 0x1b],
        [0xdb, 0x3b],
        [0xdf, 0x13],
        [0xdb, 0x13],
        [0xdf, 0x1b],
        [0xdb, 0x1b],
        [0xdf, 0x3b],
        [0xdf, 0x0b],
        [0xdb, 0x0b],
        [0xdd, 0x0b],
        [0xdf, 0x33],
    ];
    let mut at = BASE;
    let all = all.map(|bytes| {
        let insn = Decoder::with_ip(64, &bytes, at, DecoderOptions::NONE).decode();
        let bytes = bytes.to_vec();
        at += SLOT;
        Case {
            insn,
            bytes,
            at: at - SLOT,
        }
    });
    load(&all, &host, &guest);
    // The host has a page only once somebody has written to it.
    host.at(FIXED, PAGE as usize).copy_from(&[0; PAGE as usize]);
    host.protect();
    let mut cpu = SoftCpu::new(&guest.extents).unwrap();
    cpu.context_mut().cr3 = PML4;
    const ONE: u16 = 0x3fff;
    const TOP_BIT: u64 = 1 << 63;
    // Sign and exponent, and the fraction with the bit before the point.
    let numbers = [
        (0, 0),
        (ONE, TOP_BIT),
        // Inexact in all but `FSTP tbyte ptr`.
        (ONE | 0x8000, TOP_BIT | 1),
        (ONE + 200, TOP_BIT),
        (0x7ffe, u64::MAX),
        (ONE - 200, TOP_BIT),
        (ONE - 200, TOP_BIT | 1),
        (0x8001, TOP_BIT),
        // Not normal, and one that no CPU makes.
        (0, 1),
        (ONE, 1),
        // Infinite, and two that are none.
        (0x7fff, TOP_BIT),
        (0x7fff, TOP_BIT | 1 << 62),
        (0x7fff, TOP_BIT | 1),
    ];
    let masks = [0u16, 0x3f, 0x3e, 0x3d, 0x3b, 0x37, 0x2f, 0x1f];
    let maker = Maker::of_this_cpu();
    let mut random = Random(0x853c_49e6_748f_ea9b);
    let data = Box::new(random.bytes::<DATA_LEN>());
    let (mut runs, mut otherwise) = (0, 0);
    let mut met = BTreeMap::new();
    let mut wrong = Vec::new();
    for case in &all {
        let size = case.insn.memory_size().size() as u64;
        let places = (0..=size).flat_map(|n| [HOLE - n, DATA - n]);
        for (to, (exponent, fraction), mask) in places
            .flat_map(|to| numbers.map(|number| (to, number)))
            .flat_map(|(to, number)| masks.map(|mask| (to, number, mask)))
        {
            // C1 is set, and an old exception is no reason to wait.
            let status = 1 << 9 | (random.below(8) as u16) << 11 | mask;
            let control = 0x340 | (random.below(4) as u16) << 10 | mask;
            let mut before = Regs {
                gpr: std::array::from_fn(|_| random.next()),
                flags: 0x202,
                fs: 0,
                gs: 0,
                unused: 0,
                fp: [0; 512],
                high: [0; 256],
            };
            before.gpr[reg::RBX] = to;
            // One time of eight ST0 is empty.
            let tags = random.next() as u8 | if random.below(8) == 0 { 0 } else { 0xff };
            before.fp[..6].copy_from_slice(bytes_of(&[control, status, tags.into()]));
            before.fp[24..28].copy_from_slice(bytes_of(&0x1f80u32));
            for register in before.fp[32..160].chunks_exact_mut(16) {
                register[..10].copy_from_slice(&random.bytes::<10>());
            }
            before.fp[32..40].copy_from_slice(bytes_of(&fraction));
            before.fp[40..42].copy_from_slice(bytes_of(&exponent));
            let (mut soft, mut real) = (before, before);
            guest.at(DATA, DATA_LEN).copy_from(&*data);
            host.at(DATA, DATA_LEN).copy_from(&*data);
            let fault = match run(&mut cpu, &mut guest, case, &mut soft) {
                Ended::Done => None,
                Ended::Fault(fault) => Some(fault),
                exit @ (Ended::Lacks | Ended::Otherwise(_)) => {
                    panic!("{}: {exit:?}", case.text())
                }
            };
            let really = host.run(case.at, &mut real);
            runs += 1;
            let (mut ours, mut theirs) = (data.clone(), data.clone());
            guest.at(DATA, DATA_LEN).copy_to(&mut *ours);
            host.at(DATA, DATA_LEN).copy_to(&mut *theirs);
            let after = |fault, regs, data| After { fault, regs, data };
            let (ours, theirs) = (after(fault, soft, ours), after(really, real, theirs));
            let with_room = WithRoom::of(case, &before, &host);
            if let Some(fault) = refused(case, &before) {
                let what = match &with_room {
                    Some(WithRoom::Waits(regs)) => match x87_words(regs)[1] & !control & 0x1f {
                        0x01 => "invalid",
                        0x08 => "too large",
                        0x10 => "too small",
                        _ => "something else",
                    },
                    Some(WithRoom::Stores(_))
                        if size == 10 && HOLE - to >= 8 && fault.error == 6 =>
                    {
                        "a quadword fits"
                    }
                    Some(WithRoom::Stores(_)) => "a good number",
                    None => "nothing",
                };
                let what = (format!("{:?}", case.insn.mnemonic()), what);
                *met.entry(what).or_insert(0) += 1;
            }
            let start = (&before, &*data);
            match compare(case, start, ours, theirs, maker, with_room.as_ref()) {
                Ok(Alike::Yes) => {}
                Ok(Alike::Otherwise) => otherwise += 1,
                Err(text) => wrong.push(format!(
                    "{text}, with {exponent:x} {fraction:x}, control {control:x}, to {to:x}"
                )),
            }
        }
    }
    let told = format!(
        "x87 stores on {}: {runs} runs, {otherwise} otherwise. On a bad page: {met:?}\n",
        cpu_name()
    );
    std::io::Write::write_all(&mut std::io::stderr(), told.as_bytes()).unwrap();
    // What this test is for has to come up.
    for (mnemonic, what) in [
        ("Fst", "too small"),
        ("Fst", "too large"),
        ("Fstp", "too small"),
        ("Fstp", "too large"),
        ("Fstp", "a quadword fits"),
        ("Fbstp", "a quadword fits"),
        ("Fistp", "invalid"),
        ("Fbstp", "invalid"),
    ] {
        let often = met.get(&(mnemonic.to_owned(), what)).copied();
        assert!(often.unwrap_or(0) >= 8, "{mnemonic}, {what}: {often:?}");
    }
    let some = &wrong[..wrong.len().min(40)];
    assert!(
        wrong.is_empty(),
        "{} are not as on {}:\n{}",
        wrong.len(),
        cpu_name(),
        some.join("\n")
    );
}

/// No host has an address there or near it, and it is aligned for every instruction.
const NOWHERE: u64 = 1 << 63;

/// What `cases` doesn't have: whatever goes elsewhere, has RBP only as an index, loads the x87's state, or is AVX. Each has an
/// address in it.
const ELSEWHERE_AND_AVX: [&[u8]; 36] = [
    &[0xff, 0x23],                                  // jmp [rbx]
    &[0xff, 0x65, 0],                               // jmp [rbp]
    &[0xff, 0x24, 0x24],                            // jmp [rsp]
    &[0x64, 0xff, 0x65, 0],                         // jmp fs:[rbp]
    &[0xff, 0x13],                                  // call [rbx]
    &[0xff, 0x55, 0],                               // call [rbp]
    &[0xff, 0xd3],                                  // call rbx
    &[0xe8, 0, 0, 0, 0],                            // call
    &[0xc3],                                        // ret
    &[0xc2, 8, 0],                                  // ret 8
    &[0x48, 0xcf],                                  // iretq
    &[0x8b, 0x04, 0x2b],                            // mov eax, [rbx+rbp]
    &[0x89, 0x04, 0x2b],                            // mov [rbx+rbp], eax
    &[0xff, 0x24, 0x2b],                            // jmp [rbx+rbp]
    &[0xc5, 0xfc, 0x10, 0x04, 0x2b],                // vmovups ymm0, [rbx+rbp]
    &[0x8e, 0x1b],                                  // mov ds, [rbx]
    &[0x8e, 0x5d, 0],                               // mov ds, [rbp]
    &[0x0f, 0xae, 0x0b],                            // fxrstor [rbx]
    &[0x0f, 0xae, 0x4d, 0],                         // fxrstor [rbp]
    &[0x0f, 0xae, 0x13],                            // ldmxcsr [rbx]
    &[0x0f, 0xae, 0x55, 0],                         // ldmxcsr [rbp]
    &[0x0f, 0xae, 0x65, 0],                         // xsave [rbp]
    &[0x0f, 0xae, 0x6d, 0],                         // xrstor [rbp]
    &[0xc5, 0xfc, 0x10, 0x03],                      // vmovups ymm0, [rbx]
    &[0xc5, 0xfc, 0x10, 0x45, 0],                   // vmovups ymm0, [rbp]
    &[0xc5, 0xfc, 0x11, 0x45, 0],                   // vmovups [rbp], ymm0
    &[0xc5, 0xfc, 0x28, 0x45, 0],                   // vmovaps ymm0, [rbp]
    &[0x64, 0xc5, 0xfc, 0x10, 0x45, 0],             // vmovups ymm0, fs:[rbp]
    &[0x36, 0xc5, 0xfc, 0x10, 0x03],                // vmovups ymm0, ss:[rbx]
    &[0xc5, 0xf4, 0x58, 0x45, 0],                   // vaddps ymm0, ymm1, [rbp]
    &[0xc4, 0xe2, 0x75, 0x2c, 0x45, 0],             // vmaskmovps ymm0, ymm1, [rbp]
    &[0xc4, 0xe2, 0x75, 0x2e, 0x45, 0],             // vmaskmovps [rbp], ymm1, ymm0
    &[0xc4, 0xe2, 0x75, 0x92, 0x04, 0x13],          // vgatherdps ymm0, [rbx+ymm2], ymm1
    &[0xc4, 0xe2, 0x75, 0x92, 0x44, 0x15, 0],       // vgatherdps ymm0, [rbp+ymm2], ymm1
    &[0x64, 0xc4, 0xe2, 0x75, 0x92, 0x44, 0x15, 0], // vgatherdps ymm0, fs:[rbp+ymm2], ymm1
    &[0x36, 0xc4, 0xe2, 0x75, 0x92, 0x04, 0x13],    // vgatherdps ymm0, ss:[rbx+ymm2], ymm1
];

/// The same with RBP where it has RBX, if that's where its operand is. With R11 it becomes R13.
fn with_rbp(case: &Case) -> Option<Vec<u8>> {
    let front = case.bytes.len() - opcode(&case.bytes).len();
    let operand = match &case.bytes[front..] {
        [0x0f, 0x38 | 0x3a, ..] => 3,
        [0x0f, ..] => 2,
        _ => 1,
    };
    let (head, tail) = case.bytes.split_at_checked(front + operand)?;
    let bytes = match tail {
        // RBP alone needs a distance behind it.
        [modrm, tail @ ..] if modrm & 0xc7 == 3 => [head, &[modrm | 0x46, 0], tail].concat(),
        [modrm, 0x13, tail @ ..] if modrm & 0xc7 == 0x44 => [head, &[*modrm, 0x15], tail].concat(),
        _ => return None,
    };
    let insn = Decoder::with_ip(64, &bytes, case.at, DecoderOptions::NONE).decode();
    let based = matches!(insn.memory_base(), Register::RBP | Register::R13);
    (insn.code() == case.insn.code() && insn.len() == bytes.len() && based).then_some(bytes)
}

/// An address that is none. Is it the stack's fault (`#SS`), or everybody's (`#GP`)? That follows from the segment (#4665),
/// and not from the prefix alone: SS does nothing in front of `[RBX]`, and FS makes `[RBP]` a place like any other.
///
/// Each instruction runs once for each register that one of its addresses begins with, and that register points
/// [nowhere](NOWHERE).
#[test]
fn an_address_that_is_none_is_the_stacks_fault_or_not() {
    let host = Host::new();
    let mut guest = Guest::new();
    let quirk = host.movbe_66_rexw_quirk();
    // Every second one goes by RBP.
    let (mut all, movbe_skipped) = comparable(
        (cases().into_iter().enumerate())
            .map(|(i, case)| match with_rbp(&case) {
                Some(bytes) if i % 2 == 0 => {
                    let insn = Decoder::with_ip(64, &bytes, case.at, DecoderOptions::NONE).decode();
                    Case {
                        insn,
                        bytes,
                        ..case
                    }
                }
                _ => case,
            })
            .collect(),
        quirk.any(),
    );
    let compared_by_all = all.len();
    let next = all.last().unwrap().at + SLOT;
    for (i, bytes) in ELSEWHERE_AND_AVX.into_iter().enumerate() {
        let at = next + i as u64 * SLOT;
        let insn = Decoder::with_ip(64, bytes, at, DecoderOptions::NONE).decode();
        assert_eq!(insn.len(), bytes.len(), "{bytes:02x?}");
        let bytes = bytes.to_vec();
        all.push(Case { insn, bytes, at });
    }
    load(&all, &host, &guest);
    let mut cpu = SoftCpu::new(&guest.extents).unwrap();
    let ctx = cpu.context_mut();
    (ctx.cr3, ctx.xcr0) = (PML4, 7);
    ctx.cr4 |= 1 << 16 | 1 << 18; // FSGSBASE and OSXSAVE
    // An empty stack, and no exception that waits. All MMX registers are in use from the first one on, so that nothing
    // changes if a CPU sees to that first. Every byte and every lane is wanted.
    let mut good = Regs {
        gpr: [DATA + OPERAND as u64; 16],
        flags: 0x202,
        fs: 0,
        gs: 0,
        unused: 0,
        fp: [0; 512],
        high: [0xff; 256],
    };
    good.fp[..2].copy_from_slice(bytes_of(&0x37fu16));
    good.fp[4] = 0xff;
    good.fp[24..28].copy_from_slice(bytes_of(&0x1f80u32));
    good.fp[160..416].fill(0xff);
    let data = Box::new([0u8; DATA_LEN]);
    let mut factory = InstructionInfoFactory::new();
    let mut faults = BTreeMap::new();
    let mut wrong = Vec::new();
    for (i, case) in all.iter().enumerate() {
        let mut begins: Vec<_> = (factory.info(&case.insn).used_memory().iter())
            .filter(|m| m.access() != OpAccess::NoMemAccess)
            .map(|m| m.base())
            // What it reaches with 32 bits always has an address.
            .filter(|base| base.is_gpr64())
            .collect();
        begins.sort_unstable();
        begins.dedup();
        for base in begins {
            let mut regs = good;
            if let Some(index) = carrick_soft_x86::gpr_index(case.insn.memory_index()) {
                // Behind a base it makes up for the distance, so the address stays aligned.
                regs.gpr[index] = if case.insn.memory_base() == Register::None {
                    0
                } else {
                    case.insn.memory_displacement64().wrapping_neg()
                };
            }
            regs.gpr[carrick_soft_x86::gpr_index(base).unwrap()] = NOWHERE;
            let (mut soft, mut real) = (regs, regs);
            let ours = match run(&mut cpu, &mut guest, case, &mut soft) {
                Ended::Done => None,
                Ended::Fault(fault) if fault.vector == 6 && i < compared_by_all => break,
                Ended::Fault(fault) => Some(fault),
                Ended::Lacks if i < compared_by_all => break,
                exit @ (Ended::Lacks | Ended::Otherwise(_)) => {
                    wrong.push(format!("{}: {exit:?}", case.text()));
                    break;
                }
            };
            let theirs = host.run(case.at, &mut real);
            *faults.entry(theirs.map(|f| f.vector)).or_insert(0) += 1;
            let text = if ours == theirs {
                differences(case, (&soft, &data), (&real, &data))
            } else {
                Some(format!("{}: {ours:x?}, not {theirs:x?}", case.text()))
            };
            if let Some(text) = text {
                wrong.push(format!("{text} with {base:?} nowhere"));
            }
        }
    }
    let note = quirk.note(movbe_skipped);
    let told = format!("no address on {}: {faults:?}{note}\n", cpu_name());
    std::io::Write::write_all(&mut std::io::stderr(), told.as_bytes()).unwrap();
    assert!(
        wrong.is_empty(),
        "{} aren't the fault that they are on {}:\n{}",
        wrong.len(),
        cpu_name(),
        wrong.join("\n")
    );
    // Both came up often, so this looked at what it is about.
    for vector in [12, 13] {
        assert!(faults[&Some(vector)] > 1000, "{faults:?}");
    }
}

/// An x87 and an MMX instruction store where there is no page. The CPU at hand gives one of the answers that pass. The other is
/// made here, so that this doesn't need two CPUs. Whatever comes near to it is wrong, and so it is if the engine was.
#[test]
fn a_second_answer_passes_only_in_full() {
    use Maker::{Intel, Other};
    let host = Host::new();
    let mut guest = Guest::new();
    // `FISTP word ptr [RBX]` and `FILD` from there, `MOVQ [RBX], MM3` and `MOVQ MM3, [RBX]`, and what isn't MMX:
    // `MOVQ [RBX], XMM3` and `MOV [RBX], EBX`. Then `FBSTP [RBX]` and `FSTP tbyte ptr [RBX]`, and `MOVUPS [RBX], XMM3`.
    let all = [
        &[0xdf, 0x1b][..],
        &[0xdf, 0x03],
        &[0x0f, 0x7f, 0x1b],
        &[0x0f, 0x6f, 0x1b],
        &[0x66, 0x0f, 0xd6, 0x1b],
        &[0x89, 0x1b],
        &[0xdf, 0x33],
        &[0xdb, 0x3b],
        &[0x0f, 0x11, 0x1b],
        &[0xd9, 0x13],
    ];
    let all = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9].map(|n| {
        let at = BASE + n as u64 * SLOT;
        let insn = Decoder::with_ip(64, all[n], at, DecoderOptions::NONE).decode();
        let bytes = all[n].to_vec();
        Case { insn, bytes, at }
    });
    load(&all, &host, &guest);
    host.protect();
    let mut cpu = SoftCpu::new(&guest.extents).unwrap();
    cpu.context_mut().cr3 = PML4;
    let data = Box::new([0x5a; DATA_LEN]);

    // Eight numbers that are all different, and too large for 16 bits. The first is ST4. An invalid number is to be heard of.
    let (top, tags) = (4 << 11, 0xf1);
    let mut before = Regs {
        gpr: [HOLE; 16],
        flags: 0x202,
        fs: 0,
        gs: 0,
        unused: 0,
        fp: [0; 512],
        high: [0; 256],
    };
    // C1 is set, and an inexact number was there earlier.
    let old = top | 0x220;
    before.fp[..6].copy_from_slice(bytes_of(&[0x37eu16, old, tags]));
    before.fp[24..28].copy_from_slice(bytes_of(&0x1f80u32));
    for register in 0..8 {
        let number = &mut before.fp[32 + register * 16..][..10];
        number[..8].copy_from_slice(bytes_of(&(1u64 << 63 | register as u64)));
        number[8..].copy_from_slice(bytes_of(&(0x3fffu16 + 40)));
    }
    let set = |regs: &Regs, status: u16, tags: u16| {
        let mut regs = *regs;
        regs.fp[2..6].copy_from_slice(bytes_of(&[status, tags]));
        regs
    };
    let maker = Maker::of_this_cpu();
    let [
        x87_store,
        x87_load,
        mmx_store,
        mmx_load,
        sse_store,
        other,
        ten_of_bcd,
        ten,
        sixteen,
        four,
    ] = &all;
    let mut both = |case: &Case, before: &Regs| -> [After; 2] {
        let (mut soft, mut real) = (*before, *before);
        guest.at(DATA, DATA_LEN).copy_from(&*data);
        host.at(DATA, DATA_LEN).copy_from(&*data);
        let fault = match run(&mut cpu, &mut guest, case, &mut soft) {
            Ended::Fault(fault) => Some(fault),
            Ended::Done | Ended::Lacks | Ended::Otherwise(_) => None,
        };
        let really = host.run(case.at, &mut real);
        let (mut ours, mut theirs) = (data.clone(), data.clone());
        guest.at(DATA, DATA_LEN).copy_to(&mut *ours);
        host.at(DATA, DATA_LEN).copy_to(&mut *theirs);
        let after = |fault, regs, data| After { fault, regs, data };
        [after(fault, soft, ours), after(really, real, theirs)]
    };
    // The one that stands at `at` wants to store, and the CPU's own answer passes, whoever made it.
    let refuses = |both: &mut dyn FnMut(&Case, &Regs) -> [After; 2], case: &Case, before: &Regs| {
        let [soft, real] = both(case, before);
        assert_eq!(soft.fault, refused(case, before), "{}", case.text());
        assert!(soft.fault.is_some() && is_undone(&soft.regs, before) && soft.data == data);
        let with_room = WithRoom::of(case, before, &host);
        let ask = |real| {
            let with_room = with_room.as_ref();
            compare(case, (before, &data), soft.clone(), real, maker, with_room)
        };
        assert_eq!(ask(soft.clone()), Ok(Alike::Yes));
        let theirs = ask(real);
        assert!(theirs.is_ok(), "on {}: {theirs:?}", cpu_name());
        soft
    };
    let empty = set(&before, old, tags & !0x10);
    let x87 = refuses(&mut both, x87_store, &before);
    refuses(&mut both, x87_store, &empty);
    let mmx = refuses(&mut both, mmx_store, &before);
    let sse = refuses(&mut both, sse_store, &before);
    let mov = refuses(&mut both, other, &before);
    let [loads, _] = both(mmx_load, &before);

    // With an exception and a number that is too small for `FST dword ptr [RBX]`.
    let mut small = before;
    small.fp[0] = 0x6f;
    small.fp[32..42].copy_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0x80, 1, 0]);
    let from_small = refuses(&mut both, four, &small);
    // Where the page is there, the engine and every CPU leave this. "Invalid" waits, and with an empty register or without.
    // Or "too small" does. C1 is gone.
    let waits = [
        (x87_store, &before, 0x80a1 | top),
        (x87_store, &empty, 0x80e1 | top),
        (four, &small, 0x80b0 | top),
    ];
    for (case, regs, status) in waits {
        let mut there = *regs;
        there.gpr[reg::RBX] = ABSOLUTE;
        let expected = set(&there, status, x87_words(regs)[2]);
        for end in both(case, &there) {
            let differ = differences(case, (&expected, &data), (&end.regs, &end.data));
            assert_eq!((end.fault, differ), (None, None), "on {}", cpu_name());
        }
    }

    let changed = |after: &After, change: &dyn Fn(&mut After)| {
        let mut after = after.clone();
        change(&mut after);
        after
    };
    let status = |after: &After, status: u16, tags: u16| After {
        regs: set(&after.regs, status, tags),
        ..after.clone()
    };
    let ask = |case: &Case, before: &Regs, soft: &After, real: &After, by: Maker| {
        let with_room = WithRoom::of(case, before, &host);
        let (soft, real) = (soft.clone(), real.clone());
        compare(case, (before, &data), soft, real, by, with_room.as_ref())
    };

    // "Invalid", and it waits. C1 is gone.
    let none = changed(&x87, &|a| a.fault = None);
    let number_first = status(&none, 0x80a1 | top, tags);
    for by in [Intel, Other] {
        let end = ask(x87_store, &before, &x87, &number_first, by);
        assert_eq!(end, Ok(Alike::Otherwise));
    }
    // The register was empty.
    let from_empty = After {
        regs: empty,
        ..x87.clone()
    };
    let emptied = status(&none, 0x80e1 | top, tags & !0x10);
    let end = ask(x87_store, &empty, &from_empty, &emptied, Other);
    assert_eq!(end, Ok(Alike::Otherwise));
    // It was too small.
    let too_small = status(&from_small, 0x80b0 | top, tags);
    let too_small = changed(&too_small, &|a| a.fault = None);
    let end = ask(four, &small, &from_small, &too_small, Other);
    assert_eq!(end, Ok(Alike::Otherwise));
    // These numbers are stored where there is room: nobody wants to hear that one is too large, or this one is only inexact. So
    // the page's fault is the only answer, and a CPU that goes on without it is wrong.
    let mut masked = before;
    masked.fp[0] |= 1;
    let mut inexact = set(&before, top, tags);
    inexact.fp[0] = 0x5f;
    inexact.fp[32] = 1;
    for (case, regs) in [(x87_store, &masked), (four, &inexact)] {
        let soft = refuses(&mut both, case, regs);
        let mut there = *regs;
        there.gpr[reg::RBX] = ABSOLUTE;
        let [_, mut goes_on] = both(case, &there);
        assert!(goes_on.data != data, "{} stored nothing", case.text());
        goes_on.regs.gpr[reg::RBX] = regs.gpr[reg::RBX];
        for data in [&data, &goes_on.data] {
            let data = data.clone();
            let real = After {
                data,
                ..goes_on.clone()
            };
            assert!(ask(case, regs, &soft, &real, Intel).is_err());
        }
    }
    // As the Xeons leave it: MM0 is ST0 now, and was ST4.
    let turned = |after: &After, status: u16| {
        let mut after = after.clone();
        after.regs = set(&after.regs, status, tags);
        after.regs.fp[32..160].rotate_left(64);
        after
    };
    let top_first = turned(&mmx, 0x220);
    let end = ask(mmx_store, &before, &mmx, &top_first, Intel);
    assert_eq!(end, Ok(Alike::Otherwise));

    // With `TOP` at 0 there is nothing to move, so that's the engine's answer.
    let low = set(&before, 0x220, tags);
    let from_low = refuses(&mut both, mmx_store, &low);
    let end = ask(mmx_store, &low, &from_low, &from_low, Intel);
    assert_eq!(end, Ok(Alike::Yes));

    let gp = changed(&mmx, &|a| a.fault.as_mut().unwrap().vector = 13);
    let waited = set(&before, 0x80a1 | top, tags);
    let mut there = before;
    there.gpr[reg::RBX] = ABSOLUTE;
    let with = |regs: &Regs, after: &After| After {
        regs: *regs,
        ..after.clone()
    };
    let there_first = with(&set(&there, 0x80a1 | top, tags), &none);
    let there_mmx = top_came_first(mmx_store, (&there, &data), mmx.fault.unwrap(), Intel).unwrap();
    let masked_first = changed(&number_first, &|a| a.regs.fp[0] |= 1);
    // What the real CPU says is wrong, or this isn't an instruction with two answers.
    for (what, case, before, soft, real, by) in [
        (
            "nothing happened",
            x87_store,
            &before,
            &x87,
            none.clone(),
            Intel,
        ),
        (
            "it doesn't wait",
            x87_store,
            &before,
            &x87,
            status(&none, 0x21 | top, tags),
            Intel,
        ),
        (
            "it's only inexact",
            x87_store,
            &before,
            &x87,
            status(&none, 0x80a0 | top, tags),
            Intel,
        ),
        (
            "it's too large",
            x87_store,
            &before,
            &x87,
            status(&none, 0x80a8 | top, tags),
            Intel,
        ),
        (
            "the number is gone",
            x87_store,
            &before,
            &x87,
            status(&none, 0x80a1 | 5 << 11, tags),
            Intel,
        ),
        (
            "C1 is still there",
            x87_store,
            &before,
            &x87,
            status(&none, 0x82a1 | top, tags),
            Intel,
        ),
        (
            "the old exception is gone",
            x87_store,
            &before,
            &x87,
            status(&none, 0x8081 | top, tags),
            Intel,
        ),
        (
            "the register wasn't empty",
            x87_store,
            &before,
            &x87,
            status(&none, 0x80e1 | top, tags),
            Intel,
        ),
        (
            "the register was empty",
            x87_store,
            &empty,
            &from_empty,
            status(&none, 0x80a1 | top, tags & !0x10),
            Intel,
        ),
        (
            "it stored something",
            x87_store,
            &before,
            &x87,
            changed(&number_first, &|a| a.data[OPERAND] ^= 1),
            Intel,
        ),
        (
            "RAX is new",
            x87_store,
            &before,
            &x87,
            changed(&number_first, &|a| a.regs.gpr[reg::RAX] ^= 1),
            Intel,
        ),
        (
            "it's a trap",
            x87_store,
            &before,
            &x87,
            changed(&number_first, &|a| a.fault = gp.fault),
            Intel,
        ),
        (
            "nobody wants to hear of it",
            x87_store,
            &masked,
            &with(&masked, &x87),
            masked_first,
            Intel,
        ),
        (
            "another one waited before",
            x87_store,
            &waited,
            &with(&waited, &x87),
            number_first.clone(),
            Intel,
        ),
        (
            "it only loads",
            x87_load,
            &before,
            &x87,
            number_first.clone(),
            Intel,
        ),
        (
            "it isn't the x87's",
            mmx_store,
            &before,
            &mmx,
            number_first.clone(),
            Intel,
        ),
        (
            "Intel's alone do that",
            mmx_store,
            &before,
            &mmx,
            top_first.clone(),
            Other,
        ),
        (
            "the registers are as before",
            mmx_store,
            &before,
            &mmx,
            status(&mmx, 0x220, tags),
            Intel,
        ),
        (
            "TOP is another",
            mmx_store,
            &before,
            &mmx,
            status(&top_first, 0x220 | 1 << 11, 0xff),
            Intel,
        ),
        (
            "all are in use now",
            mmx_store,
            &before,
            &mmx,
            status(&top_first, 0x220, 0xff),
            Intel,
        ),
        (
            "the real fault is another",
            mmx_store,
            &before,
            &mmx,
            turned(&gp, 0x220),
            Intel,
        ),
        (
            "there is no fault",
            mmx_store,
            &before,
            &mmx,
            changed(&top_first, &|a| a.fault = None),
            Intel,
        ),
        (
            "it only loads",
            mmx_load,
            &before,
            &loads,
            turned(&loads, 0x220),
            Intel,
        ),
        (
            "it's SSE",
            sse_store,
            &before,
            &sse,
            turned(&sse, 0x220),
            Intel,
        ),
        (
            "it isn't MMX",
            other,
            &before,
            &mov,
            turned(&mov, 0x220),
            Intel,
        ),
    ] {
        let end = ask(case, before, soft, &real, by);
        assert!(end.is_err(), "{what}");
    }
    // The CPU gives its second answer, and the engine is wrong.
    let fault = |after: &After, change: &dyn Fn(&mut Fault)| {
        changed(after, &|a| change(a.fault.as_mut().unwrap()))
    };
    for (what, soft) in [
        (
            "it stored something",
            changed(&x87, &|a| a.data[OPERAND] ^= 1),
        ),
        ("RAX is new", changed(&x87, &|a| a.regs.gpr[reg::RAX] ^= 1)),
        ("a flag is new", changed(&x87, &|a| a.regs.flags ^= 1)),
        ("the number is gone", status(&x87, old + (1 << 11), tags)),
        ("the page could be read", fault(&x87, &|f| f.error = 7)),
        (
            "the fault names another byte",
            fault(&x87, &|f| f.cr2 = Some(HOLE + 1)),
        ),
        ("the fault is behind it", fault(&x87, &|f| f.rip += 2)),
        ("there is another fault", fault(&x87, &|f| f.vector = 13)),
        ("there is no fault", none.clone()),
    ] {
        let end = ask(x87_store, &before, &soft, &number_first, Intel);
        assert!(end.is_err(), "the engine: {what}");
    }
    for (what, soft) in [
        ("the tags are new", status(&mmx, old, 0xff)),
        ("TOP moved, and the registers with it", {
            let mut soft = status(&mmx, 0x220 | 3 << 11, tags);
            soft.regs.fp[32..160].rotate_right(16);
            soft
        }),
        ("the page could be read", fault(&mmx, &|f| f.error = 7)),
    ] {
        let end = ask(mmx_store, &before, &soft, &top_first, Intel);
        assert!(end.is_err(), "the engine: {what}");
    }
    // Ten bytes that begin on the good page. The first quadword of them is there, and the rest nowhere.
    let across = |n: u64| {
        let mut regs = before;
        regs.gpr[reg::RBX] = HOLE - n;
        regs
    };
    let end_of = |n: u64| DATA_LEN - n as usize;
    // 2^40 as a decimal number, and as the register has it.
    let decimal = [0x76, 0x77, 0x62, 0x11, 0x95, 0x09, 0x01, 0];
    let register = [0, 0, 0, 0, 0, 0, 0, 0x80];
    for (case, quadword) in [(ten_of_bcd, decimal), (ten, register)] {
        for n in [8, 9] {
            let before = across(n);
            let soft = refuses(&mut both, case, &before);
            let stores = |bytes: &[u8]| {
                changed(&soft, &|a| {
                    a.data[end_of(n)..][..bytes.len()].copy_from_slice(bytes)
                })
            };
            for by in [Intel, Other] {
                let end = ask(case, &before, &soft, &stores(&quadword), by);
                assert_eq!(end, Ok(Alike::Otherwise), "{} {n}", case.text());
            }
            let stored = stores(&quadword);
            for (what, real) in [
                ("only a part of the quadword", stores(&quadword[..7])),
                ("another number", stores(&[&quadword[..7], &[1]].concat())),
                (
                    "something before it",
                    changed(&stored, &|a| a.data[end_of(n) - 1] ^= 1),
                ),
                ("no fault", changed(&stored, &|a| a.fault = None)),
                ("another fault", fault(&stored, &|f| f.error = 7)),
                (
                    "the number is gone",
                    status(&stored, old + (1 << 11), tags & !0x10),
                ),
            ] {
                let end = ask(case, &before, &soft, &real, Intel);
                assert!(end.is_err(), "{what}: {} {n}", case.text());
            }
            // The engine must not do that, whatever the CPU did.
            for real in [&soft, &stored] {
                let end = ask(case, &before, &stored, real, Intel);
                assert!(end.is_err(), "the engine: {}", case.text());
            }
        }
        // Not all of the quadword fits before the page.
        let before = across(7);
        let soft = refuses(&mut both, case, &before);
        let real = changed(&soft, &|a| {
            a.data[end_of(7)..].copy_from_slice(&quadword[..7])
        });
        assert!(ask(case, &before, &soft, &real, Intel).is_err());
    }
    // The manual would allow this as well, but nobody does it.
    let before_it = across(8);
    let soft = refuses(&mut both, sixteen, &before_it);
    let real = changed(&soft, &|a| a.data[end_of(8)..].fill(0));
    assert!(ask(sixteen, &before_it, &soft, &real, Intel).is_err());

    // It says that the page is missing, and it's there.
    for (case, soft, real) in [
        (x87_store, &x87, &there_first),
        (mmx_store, &mmx, &there_mmx),
    ] {
        for cr2 in [ABSOLUTE, HOLE] {
            let soft = fault(&with(&there, soft), &|f| f.cr2 = Some(cr2));
            let end = ask(case, &there, &soft, real, Intel);
            assert!(end.is_err(), "the page is there: {}", case.text());
        }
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

#[inline(never)]
fn host_popf(is_64: bool, initial: u64, pushed: u64) -> (u64, u64) {
    let before: u64;
    let after: u64;
    if is_64 {
        // SAFETY: reserves space below the 128-byte red zone on a 16-byte-aligned stack so every
        // push/pop is naturally aligned (even with AC=1), never sets TF=1, and restores host RFLAGS
        // and RSP before returning.
        unsafe {
            asm!(
                "mov r10, rsp",
                "sub rsp, 128",
                "and rsp, -16",
                "pushfq",
                "pop r8",
                "push {initial}",
                "popfq",
                "pushfq",
                "pop {before}",
                "push {pushed}",
                "popfq",
                "pushfq",
                "pop {after}",
                "push r8",
                "popfq",
                "mov rsp, r10",
                initial = in(reg) initial,
                pushed = in(reg) pushed,
                before = out(reg) before,
                after = out(reg) after,
                out("r8") _,
                out("r10") _,
            );
        }
    } else {
        // SAFETY: same as above; writes the 16-bit operand at [rsp - 2] (2-byte aligned) and drops
        // RSP by 2 with `lea` (preserving flags) so 16-bit `popf` reads aligned memory and restores
        // RSP to the 16-byte boundary before `pushfq`.
        unsafe {
            asm!(
                "mov r10, rsp",
                "sub rsp, 128",
                "and rsp, -16",
                "pushfq",
                "pop r8",
                "push {initial}",
                "popfq",
                "pushfq",
                "pop {before}",
                "mov word ptr [rsp - 2], {pushed:x}",
                "lea rsp, [rsp - 2]",
                ".byte 0x66, 0x9d",
                "pushfq",
                "pop {after}",
                "push r8",
                "popfq",
                "mov rsp, r10",
                initial = in(reg) initial,
                pushed = in(reg) pushed,
                before = out(reg) before,
                after = out(reg) after,
                out("r8") _,
                out("r10") _,
            );
        }
    }
    (before, after)
}

/// At CPL 3, both 64-bit `POPFQ` and 16-bit `POPF` update `NT` (and the other non-privileged flags)
/// the same way the real CPU does (Intel SDM Vol. 2B Table 4-16).
#[test]
fn popf_and_popfq_at_cpl3_match_the_real_cpu() {
    let mut guest = Guest::new();
    let mut cpu = SoftCpu::new(&guest.extents).unwrap();
    cpu.context_mut().cr3 = PML4;

    const TF: u64 = 1 << 8;
    // Initial states safe at Linux CPL 3 (IF=1, IOPL=0, TF=0): NT=0, NT=1, and NT|AC|ID|DF|arith.
    let initials = [0x0000_0202u64, 0x0000_4202, 0x0024_4ed7];
    // Candidate stack values (TF=0 so the host does not SIGTRAP): clear all, set NT, set all
    // CPL-3 flags, set every bit except TF, and set only privileged/reserved bits.
    let pushed_values = [0u64, 0x0000_4002, 0x0024_4ed7, !TF, 0x001b_3200];

    let mut wrong = Vec::new();
    for (slot, (name, bytes, width)) in [
        ("popfq", &[0x9du8][..], 8u64),
        ("popf", &[0x66u8, 0x9d][..], 2u64),
    ]
    .into_iter()
    .enumerate()
    {
        let code_va = BASE + (slot as u64) * SLOT;
        let mut code = Vec::from(bytes);
        code.extend_from_slice(&[0x0f, 0x05]); // syscall terminator
        guest.at(code_va, code.len()).copy_from(&code);

        for &initial in &initials {
            for &pushed in &pushed_values {
                let (real_before, real_after) = host_popf(width == 8, initial, pushed);
                assert_eq!(
                    real_before, initial,
                    "host did not start {name} with expected RFLAGS {initial:#x}"
                );

                let rsp = DATA + OPERAND as u64;
                guest.at(rsp, 8).copy_from(bytes_of(&pushed));
                let ctx = cpu.context_mut();
                ctx.cpl = 3;
                ctx.rip = code_va;
                ctx.gpr[reg::RSP] = rsp;
                ctx.rflags = real_before;

                loop {
                    match cpu.step_block(&mut guest).unwrap() {
                        SoftCpuExit::Continue { .. } => {}
                        SoftCpuExit::Syscall { .. } => break,
                        other @ (SoftCpuExit::Hlt { .. }
                        | SoftCpuExit::Sensitive { .. }
                        | SoftCpuExit::Exception(_)
                        | SoftCpuExit::SoftwareInterrupt { .. }) => {
                            panic!("{name} exited unexpectedly: {other:?}")
                        }
                    }
                }

                assert_eq!(
                    cpu.context().gpr[reg::RSP],
                    rsp + width,
                    "RSP after {name} moved by the wrong width"
                );
                let soft_after = cpu.context().rflags;
                if soft_after != real_after {
                    wrong.push(format!(
                        "{name} (before={real_before:#x}, pushed={pushed:#x}): \
                         soft={soft_after:#x}, real={real_after:#x}"
                    ));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "flags after POPF/POPFQ at CPL 3 don't match the real CPU:\n{}",
        wrong.join("\n")
    );
}

/// If the host evicts `FIXED` (a `PROT_READ` page) before a forbidden write to it, the real CPU
/// raises `#PF` with `P=0` (error 6) instead of `P=1` (error 7) because Linux does not page in a
/// non-writable VMA on a write fault. Reading one byte of `FIXED` immediately before entering the
/// guest instruction brings `FIXED` back in with `P=1` on every run—covering swap reclaim
/// (`MADV_PAGEOUT`), PTE discard (`MADV_DONTNEED`, which also forces `P=0` on swapless hosts), and
/// NUMA balancing marks—without needing any `RLIMIT_MEMLOCK` budget.
#[test]
fn a_readonly_page_is_present_after_pageout() {
    let mut wrong = Vec::new();
    for (fill, advice, advice_name) in [
        (0x5au8, libc::MADV_PAGEOUT, "MADV_PAGEOUT"),
        (0x00u8, libc::MADV_DONTNEED, "MADV_DONTNEED"),
    ] {
        let host = Host::new();
        let mut guest = Guest::new();
        // `LOCK ADC qword ptr [RBX], RAX` — the instruction from #5081.
        let bytes = vec![0xf0, 0x48, 0x11, 0x03];
        let insn = Decoder::with_ip(64, &bytes, BASE, DecoderOptions::NONE).decode();
        let case = Case {
            insn,
            bytes,
            at: BASE,
        };
        load(std::slice::from_ref(&case), &host, &guest);
        let fixed = [fill; PAGE as usize];
        guest.at(FIXED, fixed.len()).copy_from(&fixed);
        host.at(FIXED, fixed.len()).copy_from(&fixed);
        host.protect();

        let mut cpu = SoftCpu::new(&guest.extents).unwrap();
        cpu.context_mut().cr3 = PML4;
        let data = Box::new([0u8; DATA_LEN]);
        let mut before = Regs {
            gpr: [DATA + OPERAND as u64; 16],
            flags: 0x202,
            fs: 0,
            gs: 0,
            unused: 0,
            fp: [0; 512],
            high: [0; 256],
        };
        before.gpr[reg::RBX] = FIXED;
        before.fp[..2].copy_from_slice(bytes_of(&0x37fu16));
        before.fp[24..28].copy_from_slice(bytes_of(&0x1f80u32));

        let mut ask = |stage: &str, evict_before_real: bool| -> bool {
            let (mut soft, mut real) = (before, before);
            let ours = match run(&mut cpu, &mut guest, &case, &mut soft) {
                Ended::Fault(fault) => Some(fault),
                other @ (Ended::Done | Ended::Lacks | Ended::Otherwise(_)) => {
                    panic!("{stage} ({advice_name}): engine did not fault: {other:?}")
                }
            };
            assert_eq!(
                ours.unwrap().error,
                7,
                "{stage} ({advice_name}): expected P=1 W=1 U=1 (7)"
            );
            if evict_before_real {
                // Force `FIXED` out right before `host.run` enters the real CPU.
                // SAFETY: `FIXED` is a mapped page in `host`'s window; `MADV_PAGEOUT` preserves
                // contents via swap, and `MADV_DONTNEED` is used only when `FIXED` is all zeros.
                let advised = unsafe { libc::madvise(FIXED as *mut _, PAGE as usize, advice) };
                assert_eq!(
                    advised,
                    0,
                    "madvise(FIXED, {advice_name}) failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            let theirs = host.run(case.at, &mut real);
            let after = |fault, regs| After {
                fault,
                regs,
                data: data.clone(),
            };
            match compare(
                &case,
                (&before, &data),
                after(ours, soft),
                after(theirs, real),
                Maker::of_this_cpu(),
                None,
            ) {
                Ok(Alike::Yes) => true,
                other => {
                    wrong.push(format!("{stage} ({advice_name}): {other:?}"));
                    false
                }
            }
        };

        assert!(
            ask("before eviction", false),
            "before eviction ({advice_name}) failed on {}: {}",
            cpu_name(),
            wrong.join("\n")
        );
        for _ in 0..8 {
            if !ask("after forced eviction", true) {
                break;
            }
        }
        let mut back = [0u8; PAGE as usize];
        host.at(FIXED, back.len()).copy_to(&mut back);
        assert_eq!(back, fixed, "FIXED contents changed across {advice_name}");
    }
    assert!(
        wrong.is_empty(),
        "read-only page mismatch on {}:\n{}",
        cpu_name(),
        wrong.join("\n")
    );
}

/// Only `MOVBE` with both a `66` prefix and `REX.W` is left out of the real-CPU comparison when the host
/// fails the #5077 probes, and the soft CPU itself still follows the manuals on those exact encodings
/// (including working stores, `FS:`/`GS:` overrides, `67` address size, SIB index, and `R8`–`R15`).
#[test]
fn movbe_66_rexw_exclusion_is_exact_and_soft_cpu_follows_manuals() {
    let make = |bytes: &[u8], at: u64| {
        let insn = Decoder::with_ip(64, bytes, at, DecoderOptions::NONE).decode();
        Case {
            insn,
            bytes: bytes.to_vec(),
            at,
        }
    };
    // Encodings matched by `is_movbe_66_rexw` (#5077): MOVBE load/store with both 66 prefix and REX.W.
    for skipped in [
        &[0x66u8, 0x48, 0x0f, 0x38, 0xf0, 0x03][..],
        &[0x66, 0x48, 0x0f, 0x38, 0xf1, 0x03],
        &[0x64, 0x36, 0x66, 0x48, 0x0f, 0x38, 0xf0, 0x03],
        &[0x26, 0x66, 0x48, 0x0f, 0x38, 0xf1, 0x44, 0x24, 0x10],
        &[
            0x64, 0x2e, 0x66, 0x67, 0x4f, 0x0f, 0x38, 0xf0, 0x04, 0x25, 0, 0x30, 0x60, 0x50,
        ],
    ] {
        assert!(
            is_movbe_66_rexw(&make(skipped, BASE)),
            "should skip {skipped:02x?}"
        );
    }
    // Neighbouring encodings that must never be skipped.
    for kept in [
        &[0x48u8, 0x0f, 0x38, 0xf0, 0x03][..], // 64-bit MOVBE load without 66
        &[0x48, 0x0f, 0x38, 0xf0, 0x43, 0x66], // 64-bit MOVBE load with 0x66 in disp8, not prefix
        &[0x48, 0x0f, 0x38, 0xf1, 0x03],       // 64-bit MOVBE store without 66
        &[0x66, 0x0f, 0x38, 0xf0, 0x03],       // 16-bit MOVBE load without REX.W
        &[0x66, 0x0f, 0x38, 0xf1, 0x03],       // 16-bit MOVBE store without REX.W
        &[0x0f, 0x38, 0xf0, 0x03],             // 32-bit MOVBE load
        &[0x0f, 0x38, 0xf1, 0x03],             // 32-bit MOVBE store
        &[0xf2, 0x66, 0x48, 0x0f, 0x38, 0xf0, 0x03], // CRC32 with 66 + REX.W
        &[0xf0, 0x66, 0x48, 0x0f, 0x38, 0xf0, 0x03], // LOCK + 66 + REX.W + MOVBE (#UD)
        &[0x64, 0x36, 0x66, 0x48, 0x8b, 0x03], // MOV with 64 36 66 48
    ] {
        assert!(
            !is_movbe_66_rexw(&make(kept, BASE)),
            "must not skip {kept:02x?}"
        );
    }

    // Without the host quirk, `comparable` skips nothing; with the quirk, it skips only `is_movbe_66_rexw` cases
    // and keeps every other MOVBE size/form.
    let raw = cases();
    let expected_skip = raw
        .iter()
        .filter(|c| comparable_case(c) && is_movbe_66_rexw(c))
        .count();
    assert!(expected_skip > 0, "cases() has no 66+REX.W MOVBE cases");
    for c in raw.iter().filter(|c| is_movbe_66_rexw(c)) {
        assert_eq!(c.insn.mnemonic(), Mnemonic::Movbe, "{}", c.text());
    }
    let (all_kept, none_skipped) = comparable(cases(), false);
    assert_eq!(none_skipped, 0);
    let (filtered_kept, skipped) = comparable(raw, true);
    assert_eq!(skipped, expected_skip);
    assert_eq!(all_kept.len() - filtered_kept.len(), expected_skip);
    for code in [
        Code::Movbe_r16_m16,
        Code::Movbe_m16_r16,
        Code::Movbe_r32_m32,
        Code::Movbe_m32_r32,
        Code::Movbe_r64_m64,
        Code::Movbe_m64_r64,
    ] {
        assert!(
            filtered_kept.iter().any(|c| c.insn.code() == code),
            "{code:?} disappeared from comparable(cases(), true)"
        );
    }

    // Direct soft-CPU checks for 66+REX.W MOVBE encodings (without asking the host CPU).
    let mut guest = Guest::new();
    let mut cpu = SoftCpu::new(&guest.extents).unwrap();
    cpu.context_mut().cr3 = PML4;
    let load_fs_ss = make(&[0x64, 0x36, 0x66, 0x48, 0x0f, 0x38, 0xf0, 0x03], BASE);
    let store_es_rsp = make(
        &[0x26, 0x66, 0x48, 0x0f, 0x38, 0xf1, 0x44, 0x24, 0x10],
        BASE + SLOT,
    );
    let store_plain = make(&[0x66, 0x48, 0x0f, 0x38, 0xf1, 0x03], BASE + 2 * SLOT);
    let load_gs = make(&[0x65, 0x66, 0x48, 0x0f, 0x38, 0xf0, 0x03], BASE + 3 * SLOT);
    let store_gs_es = make(
        &[0x65, 0x26, 0x66, 0x48, 0x0f, 0x38, 0xf1, 0x03],
        BASE + 4 * SLOT,
    );
    // `66 67 4f 0f 38 f0 44 8b 10`: `movbe r8, [r11d + r9d*4 + 0x10]` (67 addr-size, SIB index, R8..R15).
    let load_67_sib_hi = make(
        &[0x66, 0x67, 0x4f, 0x0f, 0x38, 0xf0, 0x44, 0x8b, 0x10],
        BASE + 5 * SLOT,
    );
    for case in [
        &load_fs_ss,
        &store_es_rsp,
        &store_plain,
        &load_gs,
        &store_gs_es,
        &load_67_sib_hi,
    ] {
        let mut code = [0u8; SLOT as usize];
        code[..case.bytes.len()].copy_from_slice(&case.bytes);
        code[case.bytes.len()..][..2].copy_from_slice(&[0x0f, 0x05]);
        guest.at(case.at, code.len()).copy_from(&code);
    }

    let base_regs = Regs {
        gpr: [0; 16],
        flags: 0x202,
        fs: 0,
        gs: 0,
        unused: 0,
        fp: [0; 512],
        high: [0; 256],
    };

    // 1. `64 36 66 48 0f 38 f0 03` honors FS: despite the dead SS: (36) prefix.
    let at_rbx = DATA + OPERAND as u64;
    let at_fs = DATA + OPERAND as u64 + 0x100;
    let at_gs = DATA + OPERAND as u64 + 0x200;
    guest
        .at(at_rbx, 8)
        .copy_from(bytes_of(&0x1122_3344_5566_7788u64));
    guest
        .at(at_fs, 8)
        .copy_from(bytes_of(&0x0102_0304_0506_0708u64));
    guest
        .at(at_gs, 8)
        .copy_from(bytes_of(&0xa1a2_a3a4_a5a6_a7a8u64));
    let mut regs = base_regs;
    regs.gpr[reg::RBX] = at_rbx;
    regs.fs = 0x100;
    assert!(matches!(
        run(&mut cpu, &mut guest, &load_fs_ss, &mut regs),
        Ended::Done
    ));
    assert_eq!(regs.gpr[reg::RAX], 0x0807_0605_0403_0201u64);

    // 2. Working `66 48 0f 38 f1 03` store swaps all 8 bytes in memory.
    let mut regs = base_regs;
    regs.gpr[reg::RBX] = at_rbx;
    regs.gpr[reg::RAX] = 0x0123_4567_89ab_cdef;
    assert!(matches!(
        run(&mut cpu, &mut guest, &store_plain, &mut regs),
        Ended::Done
    ));
    let mut stored = [0u8; 8];
    guest.at(at_rbx, 8).copy_to(&mut stored);
    assert_eq!(
        Cursor::new(&stored).take::<u64>().unwrap(),
        0x0123_4567_89ab_cdefu64.swap_bytes(),
        "66+REX.W MOVBE store did not byte-swap"
    );

    // 3. `GS:` load and store (including with a dead `ES:` prefix) honor GS base and byte-swap.
    let mut regs = base_regs;
    regs.gpr[reg::RBX] = at_rbx;
    regs.gs = 0x200;
    assert!(matches!(
        run(&mut cpu, &mut guest, &load_gs, &mut regs),
        Ended::Done
    ));
    assert_eq!(
        regs.gpr[reg::RAX],
        0xa8a7_a6a5_a4a3_a2a1u64,
        "GS: 66+REX.W MOVBE load ignored GS base"
    );
    let mut regs = base_regs;
    regs.gpr[reg::RBX] = at_rbx;
    regs.gs = 0x200;
    regs.gpr[reg::RAX] = 0x1020_3040_5060_7080;
    assert!(matches!(
        run(&mut cpu, &mut guest, &store_gs_es, &mut regs),
        Ended::Done
    ));
    let mut gs_stored = [0u8; 8];
    guest.at(at_gs, 8).copy_to(&mut gs_stored);
    assert_eq!(
        Cursor::new(&gs_stored).take::<u64>().unwrap(),
        0x1020_3040_5060_7080u64.swap_bytes(),
        "GS: ES: 66+REX.W MOVBE store ignored GS base or did not swap"
    );

    // 4. `67` address-size override + SIB index + R8..R15 (`movbe r8, [r11d + r9d*4 + 0x10]`).
    let at_sib = DATA + OPERAND as u64 + 0x300;
    guest
        .at(at_sib, 8)
        .copy_from(bytes_of(&0xf0e1_d2c3_b4a5_9687u64));
    let mut regs = base_regs;
    // Upper 32 bits are non-canonical garbage; `67` must truncate EA to 32 bits.
    regs.gpr[reg::R11] = 0xdead_beef_0000_0000 | ((at_sib - 0x50) & 0xffff_ffff);
    regs.gpr[reg::R9] = 0xcafe_babe_0000_0000 | 0x10; // 0x10 * 4 + 0x10 = 0x50
    assert!(matches!(
        run(&mut cpu, &mut guest, &load_67_sib_hi, &mut regs),
        Ended::Done
    ));
    assert_eq!(regs.gpr[reg::R8], 0x8796_a5b4_c3d2_e1f0u64);

    // 5. Non-canonical `64 36 66 48 0f 38 f0 03` with RBX nowhere raises #GP (13), not #SS (12).
    let mut regs = base_regs;
    regs.gpr[reg::RBX] = NOWHERE;
    assert!(matches!(
        run(&mut cpu, &mut guest, &load_fs_ss, &mut regs),
        Ended::Fault(Fault { vector: 13, error: 0, cr2: None, rip }) if rip == load_fs_ss.at
    ));

    // 6. Non-canonical `26 66 48 0f 38 f1 44 24 10` with RSP nowhere raises #SS (12), not #GP (13).
    let mut regs = base_regs;
    regs.gpr[reg::RSP] = NOWHERE;
    assert!(matches!(
        run(&mut cpu, &mut guest, &store_es_rsp, &mut regs),
        Ended::Fault(Fault { vector: 12, error: 0, cr2: None, rip }) if rip == store_es_rsp.at
    ));

    // 7. `66 48 0f 38 f1 03` crossing into HOLE raises #PF and leaves the 7 bytes before HOLE untouched.
    let sentinel = [0x5au8; 8];
    guest.at(HOLE - 8, 8).copy_from(&sentinel);
    let mut regs = base_regs;
    regs.gpr[reg::RBX] = HOLE - 7;
    regs.gpr[reg::RAX] = 0x0123_4567_89ab_cdef;
    assert!(matches!(
        run(&mut cpu, &mut guest, &store_plain, &mut regs),
        Ended::Fault(Fault { vector: 14, error: 6, cr2: Some(HOLE), rip }) if rip == store_plain.at
    ));
    let mut after = [0u8; 8];
    guest.at(HOLE - 8, 8).copy_to(&mut after);
    assert_eq!(
        after, sentinel,
        "cross-page 66+REX.W MOVBE store wrote partial bytes before #PF"
    );
}

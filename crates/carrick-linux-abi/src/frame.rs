//! Linux signal frames on both CPUs: layout, serialization, and strict validation of `rt_sigreturn`.
//!
//! No allocation, no unsafe code, and no large locals on the kernel stack: callers supply a
//! heap-backed [`FrameBuf`] or [`FrameView`], and every field is written or read through
//! `carrick-wire` records (`Cursor` / `Writer`).
use crate::{Cpu, FromAnyArg, SigInfo, SigStack, SignalSet, Word, call::only_here::OnlyHere};
use carrick_arch::{Cause, PAGE, UserVa};
use carrick_wire::{Cursor, Writer, laid_out, low_half, record, wrong, x86::MxcsrBits};
use core::{mem::offset_of, ops::Range};

/// Whether a signal frame placed on an alternate stack must stay at or above `ss_sp`.
///
/// Observed on real Linux: x86-64 (Linux 6.12 and 7.0) refuses with SIGSEGV when a frame placed on
/// the alternate stack reaches below `ss_sp`, even if pages below `ss_sp` are mapped writable.
/// arm64 (Linux 7.0) does not check `ss_sp` and writes the frame there, sending SIGSEGV only when
/// the underlying pages are not writable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AltstackBounds {
    /// Reject any frame whose bottom address is below `ss_sp` (x86-64).
    Checked,
    /// Check only user-address-space bounds; page permissions decide (arm64).
    MemoryOnly,
}

/// The CPU's own words for a thread's last mistake. Each frame has them, also that of a signal which somebody has sent later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LastFault {
    pub cause: Cause,
    /// CR2 on x86-64, `fault_address` on arm64.
    pub address: Word,
}
impl LastFault {
    /// It has made none.
    pub const NONE: LastFault = LastFault {
        cause: Cause::NONE,
        address: Word::ZERO,
    };
}

/// What a CPU does to vector registers and condition/direction flags when entering a signal handler.
///
/// Observed on real Linux: x86-64 (Linux 6.12 and 7.0) clears DF and TF and resets x87/SSE/AVX
/// state to fresh defaults (`fcw = 0x037f`, `mxcsr = 0x1f80`, `ymm0..15 = 0`); arm64 (Linux 7.0)
/// preserves `v0..v31`, `fpcr`, `fpsr`, `tpidr_el0`, and `NZCV`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandlerEntry {
    /// Clear DF and TF and reset vector state to a new program's defaults (x86-64).
    ResetVectorsAndDirection,
    /// Preserve vector state, `fpcr`, `fpsr`, and condition flags across handler entry (arm64).
    KeepVectorsAndFlags,
}

/// What happens when an action has no `SA_RESTORER` flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestorerPolicy {
    /// Delivery fails with SIGSEGV (`SI_KERNEL`, address 0), matching x86-64 Linux.
    FaultWithout,
    /// The handler goes back to a page of the kernel's, which begins with [`WayBack::ARM64`].
    WayBack,
}
record! {
    /// How a handler ends on arm64 if its program brings no way back of its own.
    pub struct WayBack([u32; 2]);
}
impl WayBack {
    /// `mov x8, #139` and `svc #0`. Exactly these two: whoever walks up a stack, such as a debugger, knows a signal's frame by them.
    pub const ARM64: WayBack = WayBack([0xd280_1168, 0xd400_0001]);
}

/// Which stack pointer `rt_sigreturn` checks when deciding whether `uc_stack` may replace the
/// active alternate stack (`context` on real Linux).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AltstackRestoreCheck {
    /// Check against the stack pointer active before restoring `ucontext` (x86-64).
    BeforeRestore,
    /// Check against the stack pointer restored from `ucontext` (arm64).
    AfterRestore,
}

/// Why a signal frame from `rt_sigreturn` was rejected before changing any thread state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadFrame {
    /// Frame buffer is too short or unreadable from user memory.
    Unreadable,
    /// Saved instruction pointer is in neither half of the addresses, where no program can go (x86-64).
    BadPc,
    /// Saved segment selector is not a valid 64-bit user selector (x86-64).
    BadSegment,
    /// Saved processor state sets forbidden privilege, mode, or interrupt-mask bits (arm64).
    BadFlags,
    /// Saved floating-point / vector state pointer or header is invalid (x86-64).
    BadFpstate,
    /// Tagged extension records in `__reserved` are malformed, duplicated, unknown, or miss FPSIMD (arm64).
    BadRecords,
}

record! {
    /// A 64-bit value held in a CPU register (general register, `sp`, `pc`, `rflags`, `pstate`, `fpcr`, `fpsr`).
    ///
    /// Separate from [`Word`], which stays opaque across the syscall boundary; register values must be
    /// loaded into and saved from [`carrick_arch::UserRegs`] and `Extra` on signal entry and return.
    #[derive(Default)]
    pub struct RegVal(u64);
}
impl RegVal {
    pub const ZERO: RegVal = RegVal(0);
    /// Bare: a 64-bit register value saved from or loaded into CPU state.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }
    /// Bare: the 64-bit value to load into a CPU register.
    pub const fn get(self) -> u64 {
        self.0
    }
    /// Interprets this register value as an opaque program [`Word`] (e.g. stack pointer or restorer).
    pub const fn word(self) -> Word {
        Word(self.0)
    }
}
impl OnlyHere for RegVal {}
/// A register that nobody here looks into, such as arm64's thread pointer.
impl FromAnyArg for RegVal {
    fn from_any_arg(raw: u64) -> Self {
        Self(raw)
    }
}
impl From<UserVa> for RegVal {
    fn from(va: UserVa) -> Self {
        Self(va.get())
    }
}

/// Which bytes of each of two pieces a part of both is. `None` if the part is longer than an address space.
///
/// Bare: `cut` is how many bytes the first piece has, `start` and `len` are byte offsets into both together, and so are the answers into
/// each.
fn of_each(cut: usize, start: usize, len: usize) -> Option<[Range<usize>; 2]> {
    let end = start.checked_add(len)?;
    let rest = if wrong!(TheRestBeginsAtTheStart) {
        0
    } else {
        cut
    };
    Some([
        start.min(cut)..end.min(cut),
        start.saturating_sub(rest)..end.saturating_sub(rest),
    ])
}

/// Writable scratch buffer holding a serialized signal frame in kernel memory.
///
/// It lies in two pieces, because arm64's is longer than a page and nobody can count on two free frames side by side. No field lies in
/// both of them.
pub struct FrameBuf<'a> {
    /// Bare: scratch bytes owned by the thread's frame buffer.
    first: &'a mut [u8],
    /// Bare: the scratch bytes that go on behind `first`.
    rest: &'a mut [u8],
}
impl<'a> FrameBuf<'a> {
    /// Bare: scratch bytes owned by the thread's frame buffer.
    pub fn new(bytes: &'a mut [u8]) -> Self {
        Self::in_two(bytes, &mut [])
    }
    /// `rest` goes on where `first` ends.
    ///
    /// Bare: scratch bytes owned by the thread's frame buffer.
    pub fn in_two(first: &'a mut [u8], rest: &'a mut [u8]) -> Self {
        Self { first, rest }
    }
    /// Bare: length of the buffer in bytes.
    pub fn len(&self) -> usize {
        self.first.len().saturating_add(self.rest.len())
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// The bytes of that part in each of its pieces, for a copy.
    ///
    /// Bare: `start` and `len` are byte offsets into the frame buffer, and what comes back is scratch bytes of it.
    pub fn part(self, start: usize, len: usize) -> Option<[&'a mut [u8]; 2]> {
        let [first, rest] = of_each(self.first.len(), start, len)?;
        Some([self.first.get_mut(first)?, self.rest.get_mut(rest)?])
    }
    fn clear(&mut self) {
        self.first.fill(0);
        self.rest.fill(0)
    }
    /// Writes from there on, up to the end of that piece.
    ///
    /// Bare: `at` is a byte offset into the frame buffer.
    fn starting(&mut self, at: usize) -> Option<Writer<'_>> {
        let [first, rest] = of_each(self.first.len(), at, 0)?;
        let piece = if at < self.first.len() {
            self.first.get_mut(first.start..)
        } else {
            self.rest.get_mut(rest.start..)
        };
        piece.map(Writer::new)
    }
}

/// Read-only view of a single-copied signal frame in kernel memory, in two pieces as [`FrameBuf`] is.
#[derive(Clone, Copy)]
pub struct FrameView<'a> {
    /// Bare: single-copied bytes from user memory.
    first: &'a [u8],
    /// Bare: the single-copied bytes that go on behind `first`.
    rest: &'a [u8],
}
impl<'a> FrameView<'a> {
    /// Bare: single-copied bytes from user memory.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self::in_two(bytes, &[])
    }
    /// `rest` goes on where `first` ends.
    ///
    /// Bare: single-copied bytes from user memory.
    pub fn in_two(first: &'a [u8], rest: &'a [u8]) -> Self {
        Self { first, rest }
    }
    /// Bare: length of the view in bytes.
    pub fn len(&self) -> usize {
        self.first.len().saturating_add(self.rest.len())
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Sub-view starting at `start` for `len` bytes.
    ///
    /// Bare: `start` and `len` are byte offsets into the copied frame buffer.
    pub fn slice(&self, start: usize, len: usize) -> Option<FrameView<'a>> {
        let [first, rest] = of_each(self.first.len(), start, len)?;
        Some(FrameView::in_two(
            self.first.get(first)?,
            self.rest.get(rest)?,
        ))
    }
    /// Reads from there on, up to the end of that piece.
    ///
    /// Bare: `at` is a byte offset into the copied frame buffer.
    fn starting(&self, at: usize) -> Option<Cursor<'a>> {
        let [first, rest] = of_each(self.first.len(), at, 0)?;
        if at < self.first.len() {
            Cursor::starting(self.first, first.start)
        } else {
            Cursor::starting(self.rest, rest.start)
        }
    }
}

/// Where a thread's next signal frame will be placed before CPU-specific alignment and sizing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChosenStack {
    /// Highest address below which the frame is placed.
    pub top: Word,
    /// True if switching onto a fresh alternate stack (so no leaf red zone sits below `top`).
    pub switched_to_alt: bool,
    /// Lower bound of the alternate stack if the frame lands on it (either on first switch or
    /// while already standing on it).
    pub alt_base: Option<Word>,
}

/// Whether a signal action requested delivery on the alternate stack (`SA_ONSTACK`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackChoice {
    /// Use the interrupted thread's current stack.
    Current,
    /// Switch to the alternate stack if enabled and not already on it.
    Alternate,
}

/// Chooses the stack top and alternate-stack lower bound for a signal frame.
/// Returns `None` if `alt.base + alt.len` overflows 64-bit arithmetic.
pub fn choose_stack(current_sp: Word, alt: SigStack, choice: StackChoice) -> Option<ChosenStack> {
    if alt.is_under(current_sp) {
        return Some(ChosenStack {
            top: current_sp,
            switched_to_alt: false,
            alt_base: Some(alt.base),
        });
    }
    if choice == StackChoice::Alternate && !alt.is_disabled() {
        let top = alt.base.0.checked_add(alt.len.0)?;
        return Some(ChosenStack {
            top: Word(top),
            switched_to_alt: true,
            alt_base: Some(alt.base),
        });
    }
    Some(ChosenStack {
        top: current_sp,
        switched_to_alt: false,
        alt_base: None,
    })
}

/// Byte addresses of the parts of a signal frame in user memory.
///
/// Bare: `len` is the contiguous frame byte length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FramePlaces {
    /// Lowest byte of the frame (`rsp` on x86-64, `sp` on arm64).
    pub bottom: UserVa,
    /// `ucontext_t` address (`rdx` on x86-64, `x2` on arm64).
    pub context: UserVa,
    /// `siginfo_t` address (`rsi` on x86-64, `x1` on arm64).
    pub info: UserVa,
    /// CPU-specific extra pointer: `fpstate` on x86-64, frame record (`x29`) on arm64.
    pub extra: UserVa,
    /// Total contiguous byte length of the frame from `bottom`.
    pub len: usize,
}

/// Byte offset of the validated `fpsimd_context` inside an arm64 `ucontext_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FpsimdOffset(usize);

/// Bare: raw user start address and byte length checked against [`UserVa`].
fn user_span(start: u64, len: usize) -> Option<UserVa> {
    let first = UserVa::new(start)?;
    let last = start.checked_add(len.checked_sub(1)? as u64)?;
    UserVa::new(last)?;
    Some(first)
}

pub mod x86_64 {
    //! x86-64 Linux signal frame (`rt_sigframe`, `ucontext_t`, legacy `fxsave` + `XSAVE` AVX state).
    use super::*;
    use crate::X86_64;
    use carrick_wire::x86::{StReg, XSave};

    /// Size in bytes of the uncompacted `XSAVE` area reported by `CPUID(0xD, 0).EBX`.
    ///
    /// Both the signal frame length and `AT_MINSIGSTKSZ` derive from this value so a machine with
    /// fixed guest CPUID features always lays out the same frame regardless of the host CPU.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct XSaveSize(usize);
    impl XSaveSize {
        /// x87 + SSE only (`XCR0 = 0x3`: 512-byte legacy FXSAVE + 64-byte XSAVE header).
        pub const NO_AVX: Self = Self(576);
        /// x87 + SSE + AVX (`XCR0 = 0x7`: `size_of::<XSave>()`, what `carrick-cpu-model` exposes).
        pub const AVX: Self = Self(core::mem::size_of::<XSave>());
        /// x87 + SSE + AVX + AVX-512 without MPX gap (`XCR0 = 0xe7`, e.g. AMD Zen4).
        pub const AVX512_COMPACT_LAYOUT: Self = Self(2432);
        /// x87 + SSE + AVX + AVX-512 with Intel MPX gap (`XCR0 = 0xe7`, opmask at 1088).
        pub const AVX512_INTEL_LAYOUT: Self = Self(2688);
        /// Constructs an `XSaveSize` from `CPUID(0xD, 0).EBX` (must be at least legacy FXSAVE + header).
        ///
        /// Bare: `cpuid_ebx` is the raw `EBX` register from `CPUID` leaf `0xD`, subleaf `0`.
        pub fn from_cpuid(cpuid_ebx: u32) -> Option<Self> {
            let bytes = cpuid_ebx as usize;
            if bytes < Self::NO_AVX.0 {
                None
            } else if wrong!(EveryCpuHasJustAvx) {
                Some(Self::AVX)
            } else {
                Some(Self(bytes))
            }
        }
        /// Bare: size in bytes of the `XSAVE` state area.
        pub const fn bytes(self) -> usize {
            self.0
        }
    }

    /// Length of `ucontext_t` read on `rt_sigreturn`.
    pub const UCONTEXT_LEN: usize = 304;
    /// Legacy FXSAVE portion of `fpstate`.
    pub const FXSAVE_LEN: usize = 512;
    /// Trailing 4-byte `FP_XSTATE_MAGIC2` word behind the `XSAVE` area.
    pub const MAGIC2_LEN: usize = 4;
    /// Distance from `entry_rsp` to 64-byte-aligned `fpstate` (8 `pretcode` + 304 `ucontext` + 128 `siginfo` + 16 pad).
    pub const FPSTATE_OFFSET: usize = 456;
    /// System V AMD64 ABI leaf red zone below `rsp`.
    pub const RED_ZONE: u64 = 128;
    const RED_ZONE_BYTES: usize = 128;

    /// Total `fpstate` length (`xsave + magic2`) for a given `CPUID(0xD, 0)` `XSAVE` size.
    ///
    /// Bare: byte count of the `fpstate` region.
    pub const fn fpstate_len_for_xsave(xsave: XSaveSize) -> usize {
        xsave.0.saturating_add(MAGIC2_LEN)
    }
    /// Total contiguous signal frame length (`entry_rsp` through `magic2`) for a given `XSAVE` size.
    ///
    /// Bare: byte count of the signal frame on the user stack.
    pub const fn frame_len_for_xsave(xsave: XSaveSize) -> usize {
        FPSTATE_OFFSET.saturating_add(fpstate_len_for_xsave(xsave))
    }
    /// Minimum signal stack size (`AT_MINSIGSTKSZ`) derived from the SAME [`frame_len_for_xsave`]:
    /// red zone (`128`) + worst-case 64-byte alignment padding (`63`) + frame length, rounded up to 16.
    ///
    /// Bare: byte count reported as `AT_MINSIGSTKSZ`.
    pub const fn min_sigstack_for_xsave(xsave: XSaveSize) -> usize {
        const MAX_FP_PAD: usize = 63;
        const STACK_ALIGN_MASK: usize = 15;
        let raw = RED_ZONE_BYTES
            .saturating_add(MAX_FP_PAD)
            .saturating_add(frame_len_for_xsave(xsave));
        raw.saturating_add(STACK_ALIGN_MASK) & !STACK_ALIGN_MASK
    }

    /// `XSAVE` size exposed by carrick's x86-64 CPU model (`XCR0 = 7`, `832` bytes).
    pub const XSAVE_LEN: usize = XSaveSize::AVX.0;
    const XSAVE_LEN_U32: u32 = 832;
    /// Total `fpstate` length for carrick's CPU model (`832 + 4 = 836`).
    pub const FPSTATE_LEN: usize = fpstate_len_for_xsave(XSaveSize::AVX);
    const FPSTATE_LEN_U32: u32 = 836;
    const _: () = {
        laid_out(
            XSAVE_LEN == XSAVE_LEN_U32 as usize
                && FPSTATE_LEN == FPSTATE_LEN_U32 as usize
                && RED_ZONE == RED_ZONE_BYTES as u64,
        );
    };
    /// Remaining extended portion of `fpstate` beyond legacy FXSAVE (`324` bytes).
    pub const XSAVE_TAIL_LEN: usize = FPSTATE_LEN - FXSAVE_LEN;
    /// Total contiguous frame length from `entry_rsp` (`1292` bytes, derived from [`XSaveSize::AVX`]).
    pub const FRAME_LEN: usize = frame_len_for_xsave(XSaveSize::AVX);
    /// `AT_MINSIGSTKSZ` (`1488` bytes, derived from the same [`frame_len_for_xsave`]).
    pub const LONGEST_FRAME: usize = min_sigstack_for_xsave(XSaveSize::AVX);
    // So all of it is in the first piece of its buffer.
    const _: () = laid_out(FRAME_LEN <= PAGE);

    /// 64-bit user code segment selector written to `ucontext`.
    pub const USER_CS: u16 = 0x33;
    /// 64-bit user data/stack segment selector written to `ucontext`.
    pub const USER_SS: u16 = 0x2b;
    /// In `uc_flags`: `rt_sigreturn` refuses a wrong `ss`. Without it nobody looks at that one.
    pub const UC_STRICT_RESTORE_SS: u64 = 4;
    /// `UC_FP_XSTATE (1) | UC_SIGCONTEXT_SS (2)`, and the one above.
    pub const UC_FLAGS: u64 = 3 | UC_STRICT_RESTORE_SS;
    /// `_fpx_sw_bytes.magic1` (`FP_XSTATE_MAGIC1`).
    pub const FP_XSTATE_MAGIC1: u32 = 0x4650_5853;
    /// Trailing 4-byte marker behind `XSave` (`FP_XSTATE_MAGIC2`).
    pub const FP_XSTATE_MAGIC2: u32 = 0x4650_5845;
    /// Supported `XCR0` components exposed by carrick: x87 (1) | SSE (2) | AVX (4).
    pub const XFEATURES: u64 = 7;
    /// Where the kernel's own words lie in an `fpstate`: [`FpxSwBytes`].
    const SOFTWARE_AT: usize = 464;
    /// Default x87 FPU control word after reset / `FINIT`.
    pub const DEFAULT_FCW: u16 = 0x037f;
    /// `RFLAGS` bits that `rt_sigreturn` accepts from the program:
    /// CF(0), PF(2), AF(4), ZF(6), SF(7), TF(8), DF(10), OF(11), AC(18).
    /// Excludes IOPL, NT(14), RF, VM, VIF, VIP, ID(21), and upper bits.
    pub const ALLOWED_RFLAGS: u64 = 0x0004_0dd5;
    /// `RFLAGS` bits cleared on signal handler entry: DF(10) and TF(8).
    pub const ENTRY_CLEAR_RFLAGS: u64 = (1 << 10) | (1 << 8);
    /// `IF (0x200) | reserved-always-1 (0x002)` shown in saved `ucontext.eflags`.
    pub const SAVED_ALWAYS_RFLAGS: u64 = 0x202;

    record! {
        /// General registers in Linux x86-64 `struct sigcontext` order.
        pub struct RegsImage {
            pub r8: RegVal,
            pub r9: RegVal,
            pub r10: RegVal,
            pub r11: RegVal,
            pub r12: RegVal,
            pub r13: RegVal,
            pub r14: RegVal,
            pub r15: RegVal,
            pub rdi: RegVal,
            pub rsi: RegVal,
            pub rbp: RegVal,
            pub rbx: RegVal,
            pub rdx: RegVal,
            pub rax: RegVal,
            pub rcx: RegVal,
            pub rsp: RegVal,
            pub rip: RegVal,
            pub eflags: RegVal,
        }
        /// Segment selectors in `struct sigcontext` (`cs, gs, fs, ss`).
        ///
        /// Bare: `cs`, `gs`, `fs`, `ss` are x86-64 segment selector values.
        pub struct Segments {
            pub cs: u16,
            pub gs: u16,
            pub fs: u16,
            pub ss: u16,
        }
        /// Linux x86-64 `ucontext_t` (304 bytes).
        pub struct UContext {
            pub flags: Word,
            pub link: Word,
            pub stack: SigStack,
            pub regs: RegsImage,
            pub segments: Segments,
            pub err: Word,
            pub trapno: Word,
            pub oldmask: SignalSet,
            pub cr2: Word,
            pub fpstate: Word,
            _reserved: [Word; 8],
            pub mask: SignalSet,
        }
        /// Legacy FXSAVE header (first 32 bytes of `XSave`).
        ///
        /// Bare: `fcw`, `fsw`, `ftw`, `reserved_0`, `fop`, `fip`, `fdp`, `mxcsr`, and `mxcsr_mask` are x86-64 ABI fields.
        struct FxSaveHead {
            fcw: u16,
            fsw: u16,
            ftw: u8,
            reserved_0: u8,
            fop: u16,
            fip: u64,
            fdp: u64,
            mxcsr: u32,
            mxcsr_mask: u32,
        }
        /// Linux `_fpx_sw_bytes` placed at offset 464 inside `fpstate` (`reserved_1[48..96]`).
        ///
        /// Bare: `magic1`, `extended_size`, `xfeatures`, and `xstate_size` are x86-64 fpstate ABI fields.
        struct FpxSwBytes {
            magic1: u32,
            extended_size: u32,
            xfeatures: u64,
            xstate_size: u32,
            _padding: [u32; 7],
        }
        /// First 64 bytes of the extended `XSAVE` tail (`+512..+576`).
        ///
        /// Bare: `xstate_bv`, `xcomp_bv`, and `reserved_first` are Intel SDM XSAVE header words.
        struct XSaveTailHead {
            xstate_bv: u64,
            xcomp_bv: u64,
            reserved_first: u64,
            _reserved_rest: [u64; 5],
        }
        /// Two 64-bit lanes of one `XMM` / upper `YMM` register.
        ///
        /// Bare: `lo` and `hi` are 64-bit vector register halves.
        struct Vec128 {
            lo: u64,
            hi: u64,
        }
    }
    const _: () = {
        laid_out(size_of::<RegsImage>() == 144);
        laid_out(size_of::<UContext>() == UCONTEXT_LEN);
        laid_out(offset_of!(UContext, stack) == 16);
        laid_out(offset_of!(UContext, regs) == 40);
        laid_out(offset_of!(UContext, segments) == 184);
        laid_out(offset_of!(UContext, oldmask) == 208);
        laid_out(offset_of!(UContext, fpstate) == 224);
        laid_out(offset_of!(UContext, mask) == 296);
        laid_out(size_of::<FxSaveHead>() == 32);
        laid_out(size_of::<FpxSwBytes>() == 48);
        laid_out(size_of::<XSaveTailHead>() == 64);
        laid_out(size_of::<Vec128>() == 16);
    };

    /// The kinds of registers that a frame has, as `XCR0` numbers them: x87, SSE and AVX.
    #[derive(Clone, Copy)]
    struct Kinds(u64);
    impl Kinds {
        const SSE: Kinds = Kinds(2);
        /// The CPU looks at `MXCSR` for these, whatever the area's header says of them (Intel SDM Vol. 1, 13.8.1).
        const OF_MXCSR: Kinds = Kinds(2 | 4);
        /// What is in the 512 bytes of `fxsave`.
        const SHORT: Kinds = Kinds(1 | 2);

        /// Those that a whole frame says it has, in the kernel's own word. Linux ignores the bits that it doesn't know there: real Linux has
        /// said so in `kinds_in_frames`.
        fn of(software: &FpxSwBytes) -> Kinds {
            let ignored = wrong!(NobodyAsksWhichKinds);
            Kinds(
                if ignored {
                    u64::MAX
                } else {
                    software.xfeatures
                } & XFEATURES,
            )
        }
        fn has_any_of(self, others: Kinds) -> bool {
            self.0 & others.0 != 0
        }
        /// Whether the CPU can load these. It faults if it has to look at `MXCSR`, and that has a bit that it doesn't know.
        fn go_with(self, head: &FxSaveHead, bits: MxcsrBits) -> bool {
            bits.has_all_of(head.mxcsr) || !self.has_any_of(Kinds::OF_MXCSR)
        }
    }

    impl Segments {
        /// Whether `rt_sigreturn` takes them from a frame with these flags. The program gets its own ones all the same, whatever stands
        /// there. Nobody looks at the last two bits, which are the privilege level, nor at `fs` and `gs`: real Linux has said so in
        /// `loose_frames`.
        fn are_right(&self, flags: Word) -> bool {
            let level = if wrong!(ASegmentsLevelCounts) { 0 } else { 3 };
            let ss_counts = flags.0 & UC_STRICT_RESTORE_SS != 0;
            let ss_counts = ss_counts || wrong!(EverySsCounts);
            let ss_counts = ss_counts && !wrong!(NoSsCounts);
            self.cs | level == USER_CS && (!ss_counts || self.ss | level == USER_SS)
        }
    }
    /// The address of the 512 bytes of `fxsave` is a multiple of this, or the CPU doesn't take them.
    const FXSAVE_LIES_ON: u64 = 16;
    /// The same for whole registers, as `xsave` writes them.
    const WHOLE_LIES_ON: u64 = 64;

    /// Computes all x86-64 frame addresses below `chosen.top`.
    /// Returns `None` on arithmetic underflow, non-user address, or alternate-stack underflow.
    pub fn frame_below(chosen: ChosenStack) -> Option<FramePlaces> {
        let after_rz = if !chosen.switched_to_alt && !wrong!(TheRedZoneIsWrittenOver) {
            chosen.top.0.checked_sub(RED_ZONE)?
        } else {
            chosen.top.0
        };
        let fpstate_raw = after_rz.checked_sub(FPSTATE_LEN as u64)?;
        let fpstate_u64 = fpstate_raw & !63u64;
        let bottom_u64 = fpstate_u64.checked_sub(FPSTATE_OFFSET as u64)?;
        // Linux also refuses a frame that ends just where the stack does. Then `sp` would be there, and that is no longer on it.
        // `other_stack` has asked.
        if X86_64::ALTSTACK_BOUNDS == AltstackBounds::Checked
            && let Some(base) = chosen.alt_base
            && (bottom_u64 < base.0 || bottom_u64 == base.0 && !wrong!(AFrameMayFillItsStack))
        {
            return None;
        }
        let bottom = user_span(bottom_u64, FRAME_LEN)?;
        let context = UserVa::new(bottom_u64.checked_add(8)?)?;
        let info = UserVa::new(bottom_u64.checked_add(312)?)?;
        let extra = UserVa::new(fpstate_u64)?;
        Some(FramePlaces {
            bottom,
            context,
            info,
            extra,
            len: FRAME_LEN,
        })
    }

    /// Inputs serialized into an x86-64 signal frame.
    pub struct FrameData<'a> {
        pub places: FramePlaces,
        pub restorer: Word,
        pub regs: &'a RegsImage,
        pub stack: SigStack,
        pub mask: SignalSet,
        pub info: &'a SigInfo,
        pub fault: LastFault,
        pub vectors: &'a XSave,
    }

    /// Serializes the x86-64 `ucontext_t` prefix, registers, and suffix directly into `w` without
    /// staging a 304-byte `UContext` on the kernel stack.
    fn write_ucontext_parts(w: &mut Writer<'_>, data: &FrameData<'_>) -> bool {
        let saved_eflags = RegVal::new(data.regs.eflags.get() | SAVED_ALWAYS_RFLAGS);
        let segments = Segments {
            cs: USER_CS,
            gs: 0,
            fs: 0,
            ss: USER_SS,
        };
        let regs_head = [
            data.regs.r8,
            data.regs.r9,
            data.regs.r10,
            data.regs.r11,
            data.regs.r12,
            data.regs.r13,
            data.regs.r14,
            data.regs.r15,
            data.regs.rdi,
            data.regs.rsi,
            data.regs.rbp,
            data.regs.rbx,
            data.regs.rdx,
            data.regs.rax,
            data.regs.rcx,
            data.regs.rsp,
            data.regs.rip,
            saved_eflags,
        ];
        // How `Cause` has them.
        let Cause(cause) = data.fault.cause;
        let [trapno, error] = [cause >> 32, u64::from(low_half(cause))];
        w.put(&[Word(UC_FLAGS), Word::ZERO]).is_some()
            && w.put(&data.stack).is_some()
            && w.put(&regs_head).is_some()
            && w.put(&segments).is_some()
            && w.put(&[Word(error), Word(trapno)]).is_some()
            && w.put(&data.mask).is_some()
            && w.put(&[data.fault.address, Word::from(data.places.extra)])
                .is_some()
            && w.put(&[Word::ZERO; 8]).is_some()
            && w.put(&data.mask).is_some()
    }

    /// Serializes the 836-byte x86-64 `fpstate` region directly into `w`.
    fn write_fpstate(w: &mut Writer<'_>, vectors: &XSave) -> bool {
        let has_x87 = vectors.xstate_bv & 1 != 0;
        let has_sse = vectors.xstate_bv & 2 != 0;
        let has_avx = vectors.xstate_bv & 4 != 0;
        let fx_head = if has_x87 {
            FxSaveHead {
                fcw: vectors.fcw,
                fsw: vectors.fsw,
                ftw: vectors.ftw,
                reserved_0: 0,
                fop: vectors.fop,
                fip: vectors.fip,
                fdp: vectors.fdp,
                mxcsr: vectors.mxcsr,
                mxcsr_mask: MxcsrBits::of(vectors).get(),
            }
        } else {
            FxSaveHead {
                fcw: DEFAULT_FCW,
                fsw: 0,
                ftw: 0,
                reserved_0: 0,
                fop: 0,
                fip: 0,
                fdp: 0,
                mxcsr: vectors.mxcsr,
                mxcsr_mask: MxcsrBits::of(vectors).get(),
            }
        };
        if w.put(&fx_head).is_none() {
            return false;
        }
        let zero_st = StReg::default();
        for st in &vectors.st {
            let slot = if has_x87 { st } else { &zero_st };
            if w.put(slot).is_none() {
                return false;
            }
        }
        let zero_vec = Vec128 { lo: 0, hi: 0 };
        for &[lo, hi] in &vectors.xmm {
            let slot = if has_sse { Vec128 { lo, hi } } else { zero_vec };
            if w.put(&slot).is_none() {
                return false;
            }
        }
        let sw = FpxSwBytes {
            magic1: FP_XSTATE_MAGIC1,
            extended_size: FPSTATE_LEN_U32,
            xfeatures: XFEATURES,
            xstate_size: XSAVE_LEN_U32,
            _padding: [0; 7],
        };
        let xsave_head = XSaveTailHead {
            xstate_bv: XFEATURES,
            xcomp_bv: 0,
            reserved_first: 0,
            _reserved_rest: [0; 5],
        };
        if w.put(&[Word::ZERO; 6]).is_none() || w.put(&sw).is_none() || w.put(&xsave_head).is_none()
        {
            return false;
        }
        for &[lo, hi] in &vectors.ymm_hi {
            let slot = if has_avx { Vec128 { lo, hi } } else { zero_vec };
            if w.put(&slot).is_none() {
                return false;
            }
        }
        w.put(&FP_XSTATE_MAGIC2).is_some()
    }

    /// Serializes a complete 1292-byte x86-64 signal frame into the first piece of `into`.
    #[must_use]
    pub fn write_frame(mut into: FrameBuf<'_>, data: &FrameData<'_>) -> bool {
        let Some(mut w) = into.starting(0) else {
            return false;
        };
        w.put(&data.restorer).is_some()
            && write_ucontext_parts(&mut w, data)
            && w.put(data.info).is_some()
            && w.put(&[Word::ZERO; 2]).is_some()
            && write_fpstate(&mut w, data.vectors)
            && w.len() == FRAME_LEN
    }

    /// What `rt_sigreturn` must read for x86-64 floating-point state after validating `UContext`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FpstatePlan {
        /// `fpstate == 0`: reset vector state to fresh defaults.
        Reset,
        /// Read the 512-byte legacy FXSAVE area starting here.
        LegacyAt(UserVa),
    }

    /// Restored `ucontext_t` fields applied after x86-64 `rt_sigreturn` validation succeeds.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RestoredUContext {
        pub regs: RegsImage,
        pub stack: SigStack,
        pub mask: SignalSet,
    }

    /// Reads the restored fields from a validated 304-byte x86-64 `ucontext_t` buffer without
    /// staging the whole 304-byte `UContext` on the kernel stack.
    pub fn read_ucontext(view: FrameView<'_>) -> Option<RestoredUContext> {
        if view.len() < UCONTEXT_LEN {
            return None;
        }
        let stack: SigStack = view.starting(offset_of!(UContext, stack))?.take()?;
        let regs: RegsImage = view.starting(offset_of!(UContext, regs))?.take()?;
        let mask: SignalSet = view.starting(offset_of!(UContext, mask))?.take()?;
        Some(RestoredUContext { regs, stack, mask })
    }

    /// Whether the CPU takes this as an address: bits 47 to 63 are all the same. A program may go to one in the kernel's half too. Its next
    /// instruction is a mistake then, and the signal has that address *(record: `context`)*.
    fn can_be_an_address(rip: RegVal) -> bool {
        const TOP_BITS: u32 = 16;
        let at = rip.get();
        if wrong!(NobodyGoesToTheKernelsHalf) {
            return UserVa::new(at).is_some();
        }
        at.cast_signed() << TOP_BITS >> TOP_BITS == at.cast_signed()
    }

    /// Validates a single-copied 304-byte x86-64 `ucontext_t` and returns what to read for `fpstate`.
    pub fn validate_ucontext(view: FrameView<'_>) -> Result<FpstatePlan, BadFrame> {
        if view.len() < UCONTEXT_LEN {
            return Err(BadFrame::Unreadable);
        }
        const RIP_OFF: usize = offset_of!(UContext, regs) + offset_of!(RegsImage, rip);
        let segments: Segments = view
            .starting(offset_of!(UContext, segments))
            .ok_or(BadFrame::Unreadable)?
            .take()
            .ok_or(BadFrame::Unreadable)?;
        let flags: Word = view
            .starting(offset_of!(UContext, flags))
            .ok_or(BadFrame::Unreadable)?
            .take()
            .ok_or(BadFrame::Unreadable)?;
        if !segments.are_right(flags) {
            return Err(BadFrame::BadSegment);
        }
        let rip: RegVal = view
            .starting(RIP_OFF)
            .ok_or(BadFrame::Unreadable)?
            .take()
            .ok_or(BadFrame::Unreadable)?;
        if !can_be_an_address(rip) {
            return Err(BadFrame::BadPc);
        }
        let fpstate: Word = view
            .starting(offset_of!(UContext, fpstate))
            .ok_or(BadFrame::Unreadable)?
            .take()
            .ok_or(BadFrame::Unreadable)?;
        if fpstate == Word::ZERO {
            Ok(FpstatePlan::Reset)
        } else {
            let round = if wrong!(ShortRegistersLieAsWholeOnes) {
                WHOLE_LIES_ON
            } else {
                FXSAVE_LIES_ON
            };
            if !fpstate.0.is_multiple_of(round) {
                return Err(BadFrame::BadFpstate);
            }
            let va = user_span(fpstate.0, FXSAVE_LEN).ok_or(BadFrame::BadFpstate)?;
            Ok(FpstatePlan::LegacyAt(va))
        }
    }

    /// Whether the legacy 512-byte `fpstate` advertises a valid extended `XSAVE` tail to read next.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FpstateNeed {
        /// Legacy FXSAVE only (broken `magic1` or non-extended sizes): restore x87+SSE, zero AVX.
        LegacyOnly,
        /// Read the remaining 324 bytes (`+512..+836`) starting here.
        ExtendedAt(UserVa),
    }

    /// Validates the single-copied 512-byte legacy FXSAVE region and checks `_fpx_sw_bytes`.
    pub fn inspect_fpstate_legacy(
        legacy: FrameView<'_>,
        fpstate_va: UserVa,
        bits: MxcsrBits,
    ) -> Result<FpstateNeed, BadFrame> {
        let mut cursor = legacy.starting(0).ok_or(BadFrame::Unreadable)?;
        let head: FxSaveHead = cursor.take().ok_or(BadFrame::Unreadable)?;
        let mut sw_cursor = legacy.starting(SOFTWARE_AT).ok_or(BadFrame::Unreadable)?;
        let sw: FpxSwBytes = sw_cursor.take().ok_or(BadFrame::Unreadable)?;
        let extended = sw.magic1 == FP_XSTATE_MAGIC1
            && sw.xstate_size == XSAVE_LEN_U32
            && sw.extended_size == FPSTATE_LEN_U32;
        let kinds = if extended {
            Kinds::of(&sw)
        } else {
            Kinds::SHORT
        };
        let is_seen_anyway = wrong!(AnUnusedMxcsrIsRefused);
        let kinds = if is_seen_anyway { Kinds::SHORT } else { kinds };
        if !kinds.go_with(&head, bits) || wrong!(EveryCpuHas16Bits) && head.mxcsr >> 16 != 0 {
            return Err(BadFrame::BadFpstate);
        }
        if !extended {
            return Ok(FpstateNeed::LegacyOnly);
        }
        let tail_start = fpstate_va
            .get()
            .checked_add(FXSAVE_LEN as u64)
            .ok_or(BadFrame::BadFpstate)?;
        let tail_va = user_span(tail_start, XSAVE_TAIL_LEN).ok_or(BadFrame::BadFpstate)?;
        Ok(FpstateNeed::ExtendedAt(tail_va))
    }

    /// Final validated vector restore mode for x86-64 `rt_sigreturn`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FpstateMode {
        Reset,
        LegacyOnly,
        Extended,
    }

    /// Validates the single-copied 836-byte `fpstate` that begins at `at`, once [`inspect_fpstate_legacy`] has looked at its first 512.
    pub fn validate_whole_fpstate(
        fpstate: FrameView<'_>,
        at: UserVa,
        bits: MxcsrBits,
    ) -> Result<FpstateMode, BadFrame> {
        let tail = fpstate.slice(FXSAVE_LEN, XSAVE_TAIL_LEN);
        let tail = tail.ok_or(BadFrame::Unreadable)?;
        let mut cursor = tail.starting(0).ok_or(BadFrame::Unreadable)?;
        let head: XSaveTailHead = cursor.take().ok_or(BadFrame::Unreadable)?;
        // Skip 256 bytes of `ymm_hi` to check trailing `magic2`.
        let mut magic_cursor = tail.starting(64 + 256).ok_or(BadFrame::Unreadable)?;
        let magic2: u32 = magic_cursor.take().ok_or(BadFrame::Unreadable)?;
        let is_round = at.get().is_multiple_of(WHOLE_LIES_ON);
        if !is_round && wrong!(RegistersWithoutAnEndAreWhole) {
            return Err(BadFrame::BadFpstate);
        }
        if magic2 != FP_XSTATE_MAGIC2 {
            // Then what it says of its kinds doesn't count either, so `MXCSR` does.
            let mut again = fpstate.starting(0).ok_or(BadFrame::Unreadable)?;
            let head: FxSaveHead = again.take().ok_or(BadFrame::Unreadable)?;
            let is_right = Kinds::SHORT.go_with(&head, bits);
            let is_right = is_right || wrong!(AnImpossibleMxcsrIsTaken);
            return if is_right {
                Ok(FpstateMode::LegacyOnly)
            } else {
                Err(BadFrame::BadFpstate)
            };
        }
        if !is_round && !wrong!(WholeRegistersLieAnywhere) {
            return Err(BadFrame::BadFpstate);
        }
        if head.xstate_bv & !XFEATURES != 0 || head.xcomp_bv != 0 || head.reserved_first != 0 {
            return Err(BadFrame::BadFpstate);
        }
        Ok(FpstateMode::Extended)
    }

    /// Applies validated `RFLAGS` bits onto `current`, silently ignoring forbidden bits.
    pub fn restore_rflags(current: RegVal, from_frame: RegVal) -> RegVal {
        if wrong!(AFrameMaySetAnyFlag) {
            return from_frame;
        }
        RegVal::new((current.get() & !ALLOWED_RFLAGS) | (from_frame.get() & ALLOWED_RFLAGS))
    }

    /// Applies validated vector state directly from `fpstate_bytes` (`512` or `836` bytes) into `dst`.
    /// Must only be called after validation succeeded.
    pub fn apply_fpstate(mode: FpstateMode, fpstate_bytes: FrameView<'_>, dst: &mut XSave) {
        *dst = XSave::default();
        if mode == FpstateMode::Reset {
            return;
        }
        let a_new_programs = dst.mxcsr;
        let Some(mut cursor) = fpstate_bytes.starting(0) else {
            return;
        };
        let Some(head) = cursor.take::<FxSaveHead>() else {
            return;
        };
        dst.fcw = head.fcw;
        dst.fsw = head.fsw;
        dst.ftw = head.ftw;
        dst.reserved_0 = 0;
        dst.fop = head.fop;
        dst.fip = head.fip;
        dst.fdp = head.fdp;
        dst.mxcsr = head.mxcsr;
        for slot in &mut dst.st {
            if let Some(st) = cursor.take::<StReg>() {
                *slot = st;
            }
        }
        for slot in &mut dst.xmm {
            if let Some(v) = cursor.take::<Vec128>() {
                *slot = [v.lo, v.hi];
            }
        }
        if mode == FpstateMode::LegacyOnly {
            // Legacy FXSAVE restores x87 + SSE and zeroes AVX upper halves.
            dst.xstate_bv = 3;
            return;
        }
        let Some(mut tail) = fpstate_bytes.starting(FXSAVE_LEN) else {
            return;
        };
        let Some(tail_head) = tail.take::<XSaveTailHead>() else {
            return;
        };
        let software = fpstate_bytes.starting(SOFTWARE_AT);
        let Some(software) = software.and_then(|mut at| at.take::<FpxSwBytes>()) else {
            return;
        };
        let kinds = Kinds::of(&software);
        // The CPU gives a new program's registers to each kind that isn't in here. But it always loads `MXCSR` as it stands.
        dst.xstate_bv = tail_head.xstate_bv & kinds.0;
        if !kinds.has_any_of(Kinds::SSE) && !wrong!(TheFramesMxcsrAlwaysCounts) {
            dst.mxcsr = a_new_programs
        }
        dst.xcomp_bv = 0;
        dst.header_reserved = [0; 48];
        for slot in &mut dst.ymm_hi {
            if let Some(v) = tail.take::<Vec128>() {
                *slot = [v.lo, v.hi];
            }
        }
    }
}

pub mod aarch64 {
    //! arm64 Linux signal frame (`rt_sigframe`, `ucontext_t`, tagged records, frame record).
    use super::*;
    use crate::Aarch64;

    /// Length of `siginfo_t` at the bottom of the frame.
    pub const SIGINFO_LEN: usize = 128;
    /// Fixed prefix of `ucontext_t` before `__reserved`.
    pub const UCONTEXT_HEAD_LEN: usize = 464;
    /// Tagged extension area (`__reserved`) inside `ucontext_t`.
    pub const RESERVED_LEN: usize = 4096;
    /// Length of `ucontext_t` (`464` fixed header + `4096` `__reserved`).
    pub const UCONTEXT_LEN: usize = UCONTEXT_HEAD_LEN + RESERVED_LEN;
    /// Length of the 16-byte `[x29, x30]` frame record behind `ucontext_t`.
    pub const FRAME_RECORD_LEN: usize = 16;
    /// Offset of the 16-byte `[x29, x30]` frame record from `entry_sp`.
    pub const FRAME_RECORD_OFFSET: usize = SIGINFO_LEN + UCONTEXT_LEN;
    /// Total contiguous frame length from `entry_sp` (`128 + 4560 + 16 = 4704`).
    pub const FRAME_LEN: usize = SIGINFO_LEN + UCONTEXT_LEN + FRAME_RECORD_LEN;
    /// Minimum signal stack size (`AT_MINSIGSTKSZ`) derived from [`FRAME_LEN`]:
    /// worst-case 16-byte alignment padding (`15`) + frame length, rounded up to 16 (`4720` bytes,
    /// exact match to arm64 Linux 7.0).
    ///
    /// Bare: byte count reported as `AT_MINSIGSTKSZ`.
    pub const fn min_sigstack(frame_len: usize) -> usize {
        const MAX_SP_PAD: usize = 15;
        const STACK_ALIGN_MASK: usize = 15;
        let raw = MAX_SP_PAD.saturating_add(frame_len);
        raw.saturating_add(STACK_ALIGN_MASK) & !STACK_ALIGN_MASK
    }
    /// `AT_MINSIGSTKSZ`, derived from [`FRAME_LEN`] (`4720` bytes).
    pub const LONGEST_FRAME: usize = min_sigstack(FRAME_LEN);

    /// `FPSIMD_MAGIC` (`0x46508001`).
    pub const FPSIMD_MAGIC: u32 = 0x4650_8001;
    /// Exact byte size of `struct fpsimd_context`.
    pub const FPSIMD_SIZE: u32 = 528;
    /// `ESR_MAGIC` (`0x45535201`).
    pub const ESR_MAGIC: u32 = 0x4553_5201;
    /// Exact byte size of `struct esr_context`.
    pub const ESR_SIZE: u32 = 16;

    /// `PSTATE` bits that `rt_sigreturn` refuses:
    /// mode bits `0..=3`, AArch32 bit `4`, reserved bit `5`, and DAIF interrupt masks `6..=9`.
    pub const PSTATE_FORBIDDEN: u64 = 0x3df;
    /// `PSTATE` condition flags (`NZCV`, bits `31:28`) restored by `rt_sigreturn`.
    pub const PSTATE_NZCV: u64 = 0xf << 28;

    record! {
        /// General registers, stack pointer, program counter, and `pstate` in arm64 `sigcontext`.
        pub struct RegsImage {
            pub general: [RegVal; 31],
            pub sp: RegVal,
            pub pc: RegVal,
            pub pstate: RegVal,
        }
        /// Fixed 464-byte prefix of arm64 `ucontext_t` before `__reserved[4096]`.
        pub struct UContextHead {
            pub flags: Word,
            pub link: Word,
            pub stack: SigStack,
            pub mask: SignalSet,
            _reserved: [Word; 16],
            pub fault: Word,
            pub regs: RegsImage,
            _pad: Word,
        }
        /// 8-byte header of each tagged record in `__reserved`.
        ///
        /// Bare: `magic` and `size` are the ABI record tag and byte length.
        struct RecordHead {
            magic: u32,
            size: u32,
        }
        /// 16-byte header of `struct fpsimd_context` (`fpsr` at `+8`, `fpcr` at `+12`).
        ///
        /// Bare: `fpsr` and `fpcr` are 32-bit architectural floating-point status and control registers.
        struct FpsimdHead {
            head: RecordHead,
            fpsr: u32,
            fpcr: u32,
        }
        /// One 128-bit SIMD register (`v0..v31`) as two little-endian 64-bit halves.
        ///
        /// Bare: `lo` and `hi` are 64-bit vector register halves.
        struct Vec128 {
            lo: u64,
            hi: u64,
        }
        /// 16-byte AAPCS64 frame record `[x29, x30]` at `entry_sp + 4688`.
        struct FrameRecord {
            fp: RegVal,
            lr: RegVal,
        }
    }
    const _: () = {
        laid_out(size_of::<RegsImage>() == 272);
        laid_out(size_of::<UContextHead>() == UCONTEXT_HEAD_LEN);
        laid_out(offset_of!(UContextHead, stack) == 16);
        laid_out(offset_of!(UContextHead, mask) == 40);
        laid_out(offset_of!(UContextHead, fault) == 176);
        laid_out(offset_of!(UContextHead, regs) == 184);
        laid_out(size_of::<RecordHead>() == 8);
        laid_out(size_of::<FpsimdHead>() == 16);
        laid_out(offset_of!(FpsimdHead, fpsr) == 8);
        laid_out(offset_of!(FpsimdHead, fpcr) == 12);
        laid_out(size_of::<Vec128>() == 16);
        laid_out(size_of::<FrameRecord>() == 16);
        // The buffer for a frame lies in two pieces, and the first one is a page. The frame record is all in the second. Of a context
        // that comes back, only what is in the first is ever looked at: whoever has more records than these is refused before.
        laid_out(PAGE <= FRAME_RECORD_OFFSET && FRAME_LEN <= 2 * PAGE);
        laid_out(
            UCONTEXT_HEAD_LEN
                .saturating_add(ESR_SIZE as usize)
                .saturating_add(FPSIMD_SIZE as usize)
                .saturating_add(size_of::<RecordHead>())
                <= PAGE,
        );
    };

    /// Computes all arm64 frame addresses below `chosen.top`.
    /// Follows `Aarch64::ALTSTACK_BOUNDS` (`MemoryOnly`, matching arm64 Linux 7.0).
    pub fn frame_below(chosen: ChosenStack) -> Option<FramePlaces> {
        let sp_raw = chosen.top.0.checked_sub(FRAME_LEN as u64)?;
        let sp_u64 = sp_raw & !15u64;
        if Aarch64::ALTSTACK_BOUNDS == AltstackBounds::Checked
            && let Some(base) = chosen.alt_base
            && sp_u64 < base.0
        {
            return None;
        }
        let bottom = user_span(sp_u64, FRAME_LEN)?;
        let context = UserVa::new(sp_u64.checked_add(SIGINFO_LEN as u64)?)?;
        let extra = UserVa::new(sp_u64.checked_add(FRAME_RECORD_OFFSET as u64)?)?;
        Some(FramePlaces {
            bottom,
            context,
            info: bottom,
            extra,
            len: FRAME_LEN,
        })
    }

    /// Inputs serialized into an arm64 signal frame.
    ///
    /// Bare: `vectors` holds the 32 128-bit SIMD registers.
    pub struct FrameData<'a> {
        pub regs: &'a RegsImage,
        pub stack: SigStack,
        pub mask: SignalSet,
        pub info: &'a SigInfo,
        pub fault: LastFault,
        pub vectors: &'a [u128; 32],
        pub fpcr: RegVal,
        pub fpsr: RegVal,
    }

    /// Serializes a complete 4704-byte arm64 signal frame into `into` without staging a 464-byte
    /// `UContextHead` on the kernel stack.
    #[must_use]
    pub fn write_frame(mut into: FrameBuf<'_>, data: &FrameData<'_>) -> bool {
        if into.len() < FRAME_LEN {
            return false;
        }
        into.clear();
        // 1. `siginfo_t` (0..128) + `ucontext` prefix (`flags`, `link`, `stack`, `mask` at 128..176).
        let Some(mut w) = into.starting(0) else {
            return false;
        };
        if w.put(data.info).is_none()
            || w.put(&[Word::ZERO, Word::ZERO]).is_none()
            || w.put(&data.stack).is_none()
            || w.put(&data.mask).is_none()
        {
            return false;
        }
        // 2. `sigcontext` registers (`x0..x30`, `sp`, `pc`, `pstate`) at `128 + offset_of!(UContextHead, regs)`.
        const REGS_OFF: usize = SIGINFO_LEN + offset_of!(UContextHead, regs);
        const FAULT_OFF: usize = SIGINFO_LEN + offset_of!(UContextHead, fault);
        let Some(mut fault_w) = into.starting(FAULT_OFF) else {
            return false;
        };
        if fault_w.put(&data.fault.address).is_none() {
            return false;
        }
        let Some(mut regs_w) = into.starting(REGS_OFF) else {
            return false;
        };
        if regs_w.put(data.regs).is_none() {
            return false;
        }
        // 3. `FPSIMD` tagged record at `128 + 464` (remaining `__reserved` bytes stay zeroed as terminator).
        const FPSIMD_OFF: usize = SIGINFO_LEN + UCONTEXT_HEAD_LEN;
        let Some(mut fp_w) = into.starting(FPSIMD_OFF) else {
            return false;
        };
        let fpsimd = FpsimdHead {
            head: RecordHead {
                magic: FPSIMD_MAGIC,
                size: FPSIMD_SIZE,
            },
            fpsr: low_half(data.fpsr.get()),
            fpcr: low_half(data.fpcr.get()),
        };
        if fp_w.put(&fpsimd).is_none() {
            return false;
        }
        for &v in data.vectors {
            let pair = Vec128 {
                lo: u64::try_from(v & u128::from(u64::MAX)).unwrap_or(0),
                hi: u64::try_from(v >> 64).unwrap_or(0),
            };
            if fp_w.put(&pair).is_none() {
                return false;
            }
        }
        // Behind them the syndrome, if there is one.
        let Cause(syndrome) = data.fault.cause;
        if syndrome != 0 {
            let head = RecordHead {
                magic: ESR_MAGIC,
                size: ESR_SIZE,
            };
            if fp_w.put(&head).is_none() || fp_w.put(&Word(syndrome)).is_none() {
                return false;
            }
        }
        // 4. Frame record `[x29, x30]` at `4688..4704`.
        let Some(mut record_w) = into.starting(FRAME_RECORD_OFFSET) else {
            return false;
        };
        let frame_record = FrameRecord {
            fp: data.regs.general[29],
            lr: data.regs.general[30],
        };
        record_w.put(&frame_record).is_some()
    }

    /// Restored arm64 `ucontext_t` control fields (general registers are read into the caller's slice).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RestoredMeta {
        pub sp: RegVal,
        pub pc: RegVal,
        pub pstate: RegVal,
        pub stack: SigStack,
        pub mask: SignalSet,
    }

    /// Reads the validated arm64 registers directly into `general` and returns the remaining fields,
    /// avoiding a 464-byte `UContextHead` local on the kernel stack.
    ///
    /// Bare: `general` is the CPU's 31 general-purpose registers `x0..x30`.
    pub fn read_ucontext_into(
        view: FrameView<'_>,
        general: &mut [u64; 31],
    ) -> Option<RestoredMeta> {
        if view.len() < UCONTEXT_LEN {
            return None;
        }
        let stack: SigStack = view.starting(offset_of!(UContextHead, stack))?.take()?;
        let mask: SignalSet = view.starting(offset_of!(UContextHead, mask))?.take()?;
        let mut reg_cursor = view.starting(offset_of!(UContextHead, regs))?;
        for dst in general.iter_mut() {
            let r: RegVal = reg_cursor.take()?;
            *dst = r.get();
        }
        let sp: RegVal = reg_cursor.take()?;
        let pc: RegVal = reg_cursor.take()?;
        let pstate: RegVal = reg_cursor.take()?;
        Some(RestoredMeta {
            sp,
            pc,
            pstate,
            stack,
            mask,
        })
    }

    /// Validates a single-copied 4560-byte arm64 `ucontext_t` before mutating any state.
    /// On failure, returns the reason and the fault address (`uc.sp`) to report in `SIGSEGV`.
    pub fn validate_ucontext(view: FrameView<'_>) -> Result<FpsimdOffset, (BadFrame, Word)> {
        if view.len() < UCONTEXT_LEN {
            return Err((BadFrame::Unreadable, Word::ZERO));
        }
        const SP_OFF: usize = offset_of!(UContextHead, regs) + offset_of!(RegsImage, sp);
        let mut tail = view
            .starting(SP_OFF)
            .ok_or((BadFrame::Unreadable, Word::ZERO))?;
        let sp: RegVal = tail.take().ok_or((BadFrame::Unreadable, Word::ZERO))?;
        let pc: RegVal = tail.take().ok_or((BadFrame::Unreadable, Word::ZERO))?;
        let pstate: RegVal = tail.take().ok_or((BadFrame::Unreadable, Word::ZERO))?;
        let fault_addr = sp.word();
        // Any `pc` will do. The program goes there, and its next instruction is the mistake *(record: `context`)*.
        if UserVa::new(pc.get()).is_none() && wrong!(NobodyGoesToTheKernelsHalf) {
            return Err((BadFrame::BadPc, fault_addr));
        }
        if pstate.get() & PSTATE_FORBIDDEN != 0 && !wrong!(AFrameMaySetAnyFlag) {
            return Err((BadFrame::BadFlags, fault_addr));
        }
        let mut off = 0usize;
        let mut fpsimd_off: Option<usize> = None;
        let mut saw_esr = false;
        let mut terminated = false;
        while off.checked_add(8).is_some_and(|end| end <= RESERVED_LEN) {
            let abs_off = UCONTEXT_HEAD_LEN
                .checked_add(off)
                .ok_or((BadFrame::BadRecords, fault_addr))?;
            let mut rec = view
                .starting(abs_off)
                .ok_or((BadFrame::BadRecords, fault_addr))?;
            let rh: RecordHead = rec.take().ok_or((BadFrame::BadRecords, fault_addr))?;
            if rh.magic == 0 && rh.size == 0 {
                terminated = true;
                break;
            }
            if rh.size < 8 || !rh.size.is_multiple_of(16) {
                return Err((BadFrame::BadRecords, fault_addr));
            }
            let next = off
                .checked_add(rh.size as usize)
                .filter(|&end| end <= RESERVED_LEN)
                .ok_or((BadFrame::BadRecords, fault_addr))?;
            match rh.magic {
                FPSIMD_MAGIC if rh.size == FPSIMD_SIZE && fpsimd_off.is_none() => {
                    fpsimd_off = Some(abs_off);
                }
                ESR_MAGIC if rh.size == ESR_SIZE && !saw_esr => {
                    saw_esr = true;
                }
                _ => return Err((BadFrame::BadRecords, fault_addr)),
            }
            off = next;
        }
        if !terminated {
            return Err((BadFrame::BadRecords, fault_addr));
        }
        let Some(fpsimd_off) = fpsimd_off else {
            return Err((BadFrame::BadRecords, fault_addr));
        };
        Ok(FpsimdOffset(fpsimd_off))
    }

    /// Filters validated `pstate` bits restored by `rt_sigreturn`.
    pub fn restore_pstate(from_frame: RegVal) -> RegVal {
        if wrong!(AFrameMaySetAnyFlag) {
            return from_frame;
        }
        RegVal::new(from_frame.get() & PSTATE_NZCV)
    }

    /// Reads the validated `FPSIMD` record directly into `vectors` and returns `(fpcr, fpsr)`.
    ///
    /// Bare: `vectors` holds the 32 128-bit SIMD/FP registers `v0..v31`.
    pub fn read_fpsimd(
        view: FrameView<'_>,
        offset: FpsimdOffset,
        vectors: &mut [u128; 32],
    ) -> Option<(RegVal, RegVal)> {
        let mut cursor = view.starting(offset.0)?;
        let head: FpsimdHead = cursor.take()?;
        for slot in vectors.iter_mut() {
            let pair: Vec128 = cursor.take()?;
            *slot = u128::from(pair.lo) | (u128::from(pair.hi) << 64);
        }
        Some((
            RegVal::new(u64::from(head.fpcr)),
            RegVal::new(u64::from(head.fpsr)),
        ))
    }
}

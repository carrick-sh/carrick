//! Where each CPU keeps a call and its answer: syscall(2), "Architecture calling conventions",
//! and how each CPU saves and restores signal frames.
//!
//! On x86-64 Linux, a program can also make a 32-bit call, with `int 0x80`. Here that is a fault: the CPU
//! layer lets a program through no gate but the breakpoint's.
use crate::Arg;
use carrick_arch::{Arch, Cause, ReadsId, UserFault, UserRegs, UserVa};
use carrick_elf::Machine;
use carrick_kernel::{Trouble, WaitingIn};
use carrick_linux_abi::{
    Answer, Call, ChildStack, ChosenStack, Cpu, CpuCan, Errno, Feature, FpsimdOffset, FrameBuf,
    FramePlaces, FrameView, LastFault, RegVal, SegmentBase, SigCode, SigInfo, SigStack, Signal,
    SignalSet, Word,
};
use carrick_mem::{NoAccess, Sys};
use carrick_wire::{low_half, wrong};
use core::ffi::CStr;

/// What a signal handler begins with on entry.
#[derive(Clone, Copy, Debug)]
pub struct Begins {
    pub signal: Signal,
    pub handler: UserVa,
    pub restorer: RegVal,
    pub places: FramePlaces,
}

/// Non-CPU metadata serialized into a signal frame alongside registers and `Extra`.
pub struct FrameInputs<'a> {
    pub places: FramePlaces,
    pub restorer: Word,
    pub stack: SigStack,
    pub mask: SignalSet,
    pub info: &'a SigInfo,
    pub fault: LastFault,
}

/// A program's own mistake, as Linux tells the program of it: `si_signo`, `si_code` and `si_addr` of sigaction(2), and what the CPU says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mistake {
    pub signal: Signal,
    pub code: SigCode,
    pub address: Word,
    /// What this frame shows, and each later one until the next mistake.
    pub shows: LastFault,
}
impl Mistake {
    /// Bare: `va` can be an address that no [`UserVa`] can hold.
    fn about(signal: Signal, code: SigCode, va: u64, cause: Cause) -> Mistake {
        let address = Word::from(if wrong!(TheAddressIsThePages) {
            va & !0xfff
        } else {
            va
        });
        Mistake {
            signal,
            code,
            address,
            shows: LastFault { cause, address },
        }
    }
    fn of_memory(va: UserVa, why: NoAccess, cause: Cause) -> Mistake {
        let code = match why {
            NoAccess::NothingThere => SigCode::SEGV_MAPERR,
            NoAccess::NotAllowed | NoAccess::PageNotAllowed | NoAccess::OnlyData => {
                SigCode::SEGV_ACCERR
            }
        };
        Mistake::about(Signal::SIGSEGV, code, va.get(), cause)
    }
    /// mmap(2), "SIGBUS".
    fn past_the_end(va: UserVa, cause: Cause) -> Mistake {
        Mistake::about(Signal::SIGBUS, SigCode::BUS_ADRERR, va.get(), cause)
    }
    /// Bare: `va` is an address that no [`UserVa`] can hold.
    fn out_of_reach(va: u64, cause: Cause) -> Mistake {
        Mistake::about(Signal::SIGSEGV, SigCode::SEGV_MAPERR, va, cause)
    }
}

/// Which stage of the single-copy `rt_sigreturn` read loop is being validated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigreturnStage {
    /// Primary `ucontext_t` in `room[0..uc_len]`.
    Context,
    /// Legacy 512-byte FXSAVE area in `room[304..816]` (x86-64).
    LegacyFp,
    /// Extended 324-byte `XSAVE` tail in `room[816..1140]` (x86-64).
    ExtendedFp,
}
impl SigreturnStage {
    pub(crate) fn next(self) -> Option<SigreturnStage> {
        match self {
            SigreturnStage::Context => Some(SigreturnStage::LegacyFp),
            SigreturnStage::LegacyFp => Some(SigreturnStage::ExtendedFp),
            SigreturnStage::ExtendedFp => None,
        }
    }
}

/// Primary `ucontext_t` region that `rt_sigreturn` copies once from user memory.
///
/// Bare: `len` is the byte count to copy into the start of the thread's frame buffer.
#[derive(Clone, Copy, Debug)]
pub struct SigreturnRead {
    pub at: UserVa,
    pub len: usize,
}

/// Vector restore mode decided by `sigreturn_validate` before committing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreVectors {
    /// Reset vector state to fresh defaults (`x86-64` when `fpstate == 0`).
    Reset,
    /// Restore legacy x87/SSE 512B area and zero AVX upper halves (`x86-64` fallback).
    Legacy,
    /// Restore full x87/SSE/AVX 832B `XSAVE` area (`x86-64`).
    Extended,
    /// Restore arm64 `FPSIMD` record at this validated offset inside `ucontext_t`.
    Arm64(FpsimdOffset),
}

/// Non-overlapping slice inside the thread's frame buffer where a `rt_sigreturn` read lands.
///
/// Bare: `offset` and `len` are byte positions within the thread's frame buffer.
#[derive(Clone, Copy, Debug)]
pub struct FrameSlice {
    pub offset: usize,
    pub len: usize,
}

/// Result of one stage of single-copy `rt_sigreturn` validation.
#[derive(Clone, Copy, Debug)]
pub enum SigreturnStep {
    /// All bytes have been copied once and validated; ready to commit.
    Ready(RestoreVectors),
    /// Copy `into.len` more bytes from `at` into `room[into.offset..]`, then validate the next stage.
    ReadMore { at: UserVa, into: FrameSlice },
}

/// Validated metadata returned when `rt_sigreturn` commits registers.
#[derive(Clone, Copy, Debug)]
pub struct SigreturnReady {
    pub mask: SignalSet,
    pub stack: SigStack,
    pub restored_sp: Word,
}

/// Failure from `rt_sigreturn` validation, with the address to report in `SIGSEGV`'s `si_addr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigreturnFailed {
    pub addr: Word,
}

/// What Linux shows of a thread that has stopped in the middle of a call. Its two CPUs differ there *(record: `proc_syscall-stopped`)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoppedInACall {
    /// The call and its arguments, as if it only waited: x86-64.
    ShowsTheCall,
    /// Only its stack and where it is, as if it was in no call: arm64.
    ShowsNoCall,
}
impl StoppedInACall {
    /// What there is to show of a thread that stands.
    pub(crate) fn shows(self, its: WaitingIn) -> WaitingIn {
        match (self, its) {
            (StoppedInACall::ShowsNoCall, WaitingIn::Call { sp, pc, .. }) => {
                WaitingIn::Other { sp, pc }
            }
            (StoppedInACall::ShowsNoCall, WaitingIn::Other { .. })
            | (StoppedInACall::ShowsTheCall, _) => its,
        }
    }
}
pub trait LinuxRegs: UserRegs + Clone {
    /// What else Linux does in a way of its own here.
    type Cpu: Cpu;
    /// What there is of a thread in the CPU beside these: [`Arch::Extra`].
    type Extra;
    /// What `rt_sigreturn` has to know of this very CPU before it believes a frame.
    type CanLoad: Copy;
    /// Whose programs run here.
    const MACHINE: Machine;
    /// What Linux calls this CPU, in `AT_PLATFORM` and in uname(2).
    const PLATFORM: &'static CStr;
    /// What `/proc/<pid>/syscall` says of a thread that has stopped in the middle of a call.
    const STOPPED_IN_A_CALL: StoppedInACall;
    /// What a program is told that this CPU can do. Whoever asks the CPU itself hears the same.
    fn can() -> CpuCan;
    /// The program asks the CPU. If Linux answers for it, the program has its answer now and goes on. On x86-64 `CPUID`
    /// answers, and doesn't come to the kernel.
    fn hears(&mut self, _: ReadsId) -> Heard {
        Heard::Nothing
    }
    /// The arguments are in the same order on both CPUs.
    ///
    /// Only for the door, once for each call, and `clippy.toml` sees to that. Each time gives six arguments that nobody
    /// has read yet.
    fn call(&self) -> (Call, [Arg; 6]);
    /// For a test that wants to know what a thread is about.
    ///
    /// Bare: the call's number.
    fn number(&self) -> u32;
    /// Whose that call is. `None` if every program has it, or if nobody knows it.
    fn feature(&self) -> Option<Feature>;
    fn answer(&mut self, a: Answer);
    /// The program makes its call once more. Not after an [`answer`](LinuxRegs::answer), which writes over what the call needs.
    fn again(&mut self);
    /// The program goes on with its stack there. Linux takes any place. One that this CPU can't have a stack at is SIGBUS at the program's
    /// first use of it, and never EINVAL, as clone(2) says of arm64 *(record: `clone3-by-clone`)*.
    fn moves_to(&mut self, stack: ChildStack);
    /// `None` if this CPU has no such thing. Then it hasn't got arch_prctl(2) either.
    fn base(extra: &mut Self::Extra, which: SegmentBase) -> Option<Base<'_>>;
    /// The thread finds its own data by this: `CLONE_SETTLS`. On x86-64 it's where FS begins, and EPERM for an address that no program can
    /// have. On arm64 it can be any number.
    fn thread_pointer(extra: &mut Self::Extra, to: Arg) -> Result<(), Errno>;
    /// Where the program's stack is now. It can be any number.
    fn sp(&self) -> Word;
    /// The program goes on there, with all else as it is.
    fn goes_on_at(&mut self, at: UserVa);

    /// What Linux makes of this mistake. The program is still where it has made it, and `extra` is as the CPU has just saved it. `before` is
    /// what the thread's last mistake has shown.
    fn mistake(&self, trouble: Trouble, extra: &Self::Extra, before: LastFault) -> Mistake;
    /// Computes where a signal frame sits below `chosen.top`. `None` if no room in user space or bounds fail.
    fn frame_below(chosen: ChosenStack) -> Option<FramePlaces>;
    /// Serializes a complete signal frame into `into` (backed by the thread's heap frame buffer).
    #[must_use]
    fn write_frame(
        &self,
        extra: &Self::Extra,
        inputs: &FrameInputs<'_>,
        into: FrameBuf<'_>,
    ) -> bool;
    /// Sets general registers, stack pointer, program counter, and flags to enter the signal handler.
    fn begin_handler(&mut self, how: &Begins);
    /// Resets vector registers in `extra` for CPUs whose `HANDLER_ENTRY` resets them on handler entry.
    fn reset_handler_extra(extra: &mut Self::Extra);
    /// Where `rt_sigreturn` reads the primary `ucontext_t`. `None` if outside user space.
    fn sigreturn_context(&self) -> Option<SigreturnRead>;
    /// `extra` is as the CPU has just saved it.
    fn can_load(extra: &Self::Extra) -> Self::CanLoad;
    /// Validates one stage of the single-copied buffer in `room`.
    fn sigreturn_validate(
        stage: SigreturnStage,
        room: FrameView<'_>,
        can_load: Self::CanLoad,
    ) -> Result<SigreturnStep, SigreturnFailed>;
    /// Infallibly applies validated general registers and flags from `room`.
    fn sigreturn_apply_regs(&mut self, room: FrameView<'_>) -> SigreturnReady;
    /// Infallibly applies validated vector registers from `room` into `extra`.
    fn sigreturn_apply_extra(extra: &mut Self::Extra, room: FrameView<'_>, mode: RestoreVectors);
}
/// Whether there was an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    Answer,
    /// Linux has none either. So the program has made a mistake.
    Nothing,
}
/// One of a program's segment bases, in its CPU's own state.
pub struct Base<'a>(&'a mut u64);
impl Base<'_> {
    /// A program can set it without us, to any number at all.
    pub(crate) fn get(&self) -> Word {
        Word::from(*self.0)
    }
    pub(crate) fn set(self, to: UserVa) {
        *self.0 = to.get()
    }
}
/// The one that a program of this machine runs on.
pub(crate) type CpuOf<S> = <<<S as Sys>::A as Arch>::Regs as LinuxRegs>::Cpu;

#[cfg(any(target_arch = "x86_64", not(target_os = "none")))]
mod x86_impl {
    use super::*;
    use carrick_linux_abi::{X86_64, frame::x86_64 as abi};
    use carrick_wire::{
        must,
        x86::{MxcsrBits, XSave},
    };

    /// A bit for each kind of floating-point mistake. They are in the same order in the x87's two words and in both halves of `MXCSR`.
    #[derive(Clone, Copy)]
    struct FloatKinds(u32);
    /// The first of these that isn't masked decides.
    fn code_of_a_float(noted: FloatKinds, masked: FloatKinds) -> SigCode {
        const INVALID: u32 = 1;
        const DENORMAL: u32 = 1 << 1;
        const DIVISION: u32 = 1 << 2;
        const TOO_LARGE: u32 = 1 << 3;
        const TOO_SMALL: u32 = 1 << 4;
        const NOT_EXACT: u32 = 1 << 5;
        let codes = [
            (INVALID, SigCode::FPE_FLTINV),
            (DIVISION, SigCode::FPE_FLTDIV),
            (TOO_LARGE, SigCode::FPE_FLTOVF),
            (TOO_SMALL | DENORMAL, SigCode::FPE_FLTUND),
            (NOT_EXACT, SigCode::FPE_FLTRES),
        ];
        let open = if wrong!(MaskedMistakesCount) {
            noted.0
        } else {
            noted.0 & !masked.0
        };
        let found = codes.into_iter().find(|(bits, _)| open & bits != 0);
        found.map_or(SigCode::KERNEL, |(_, code)| code)
    }
    /// Which signal a mistake is on x86-64, and what is behind it: see [`LinuxRegs::mistake`]. `at` is where the program is.
    pub(super) fn mistake(
        at: Word,
        trouble: Trouble,
        vectors: &XSave,
        before: LastFault,
    ) -> Mistake {
        const SSE: u32 = 19;
        /// The bit of a page fault's error code that says so.
        const IS_THERE: u64 = 1;
        // CR2 stays as it was after the last page fault that was a mistake.
        let with = |signal, code, address, cause| Mistake {
            signal,
            code,
            address,
            shows: LastFault {
                cause,
                address: before.address,
            },
        };
        match trouble {
            // Linux brings a page that may be read before it says that nobody may run it. So it's always there *(record: `faults`)*.
            Trouble::Memory { va, why, cause, .. }
                if why == NoAccess::PageNotAllowed
                    || why == NoAccess::OnlyData && !wrong!(DataIsNeverThere) =>
            {
                Mistake::of_memory(va, why, Cause(cause.0 | IS_THERE))
            }
            Trouble::Memory { va, why, cause, .. } => Mistake::of_memory(va, why, cause),
            // Linux says the same of a tree that is full *(asked once, a tmpfs)*.
            Trouble::PastTheEnd { va, cause, .. } | Trouble::NoRoom { va, cause, .. } => {
                Mistake::past_the_end(va, cause)
            }
            Trouble::Cpu(fault, cause) => match fault {
                UserFault::OutOfReach { va, .. } => {
                    // The kernel's half always counts as there, whatever our own tables say.
                    let cause = if wrong!(TheKernelsHalfIsEmpty) {
                        cause
                    } else {
                        Cause(cause.0 | IS_THERE)
                    };
                    Mistake::out_of_reach(va, cause)
                }
                UserFault::Undefined | UserFault::ReadsId(_) => {
                    with(Signal::SIGILL, SigCode::ILL_ILLOPN, at, cause)
                }
                UserFault::Breakpoint => with(Signal::SIGTRAP, SigCode::KERNEL, Word::ZERO, cause),
                UserFault::Step => with(Signal::SIGTRAP, SigCode::TRAP_TRACE, at, cause),
                UserFault::Divide => with(Signal::SIGFPE, SigCode::FPE_INTDIV, at, cause),
                UserFault::Float => {
                    let (noted, masked) = if cause.0 >> 32 == u64::from(SSE) {
                        (vectors.mxcsr, vectors.mxcsr >> 7)
                    } else {
                        (vectors.fsw.into(), vectors.fcw.into())
                    };
                    let code = code_of_a_float(FloatKinds(noted), FloatKinds(masked));
                    with(Signal::SIGFPE, code, at, cause)
                }
                UserFault::GeneralProtection => {
                    with(Signal::SIGSEGV, SigCode::KERNEL, Word::ZERO, cause)
                }
                UserFault::Stack => with(Signal::SIGBUS, SigCode::KERNEL, Word::ZERO, cause),
                UserFault::Unaligned { va } => {
                    let its = va.map_or(Word::ZERO, Word::from);
                    with(Signal::SIGBUS, SigCode::BUS_ADRALN, its, cause)
                }
            },
        }
    }

    fn save_regs(regs: &carrick_cpu_x86::Regs) -> abi::RegsImage {
        abi::RegsImage {
            r8: RegVal::new(regs.r8),
            r9: RegVal::new(regs.r9),
            r10: RegVal::new(regs.r10),
            r11: RegVal::new(regs.r11),
            r12: RegVal::new(regs.r12),
            r13: RegVal::new(regs.r13),
            r14: RegVal::new(regs.r14),
            r15: RegVal::new(regs.r15),
            rdi: RegVal::new(regs.rdi),
            rsi: RegVal::new(regs.rsi),
            rbp: RegVal::new(regs.rbp),
            rbx: RegVal::new(regs.rbx),
            rdx: RegVal::new(regs.rdx),
            rax: RegVal::new(regs.rax),
            rcx: RegVal::new(regs.rcx),
            rsp: RegVal::new(regs.rsp),
            rip: RegVal::new(regs.rip),
            eflags: RegVal::new(regs.rflags),
        }
    }

    pub(super) fn validate_x86(
        stage: SigreturnStage,
        room: FrameView<'_>,
        bits: MxcsrBits,
    ) -> Result<SigreturnStep, SigreturnFailed> {
        const FAIL: SigreturnFailed = SigreturnFailed { addr: Word::ZERO };
        let err = |_| FAIL;
        match stage {
            SigreturnStage::Context => {
                let fpstate = abi::validate_ucontext(room).map_err(err)?;
                match fpstate {
                    abi::FpstatePlan::Reset => Ok(SigreturnStep::Ready(RestoreVectors::Reset)),
                    abi::FpstatePlan::LegacyAt(va) => Ok(SigreturnStep::ReadMore {
                        at: va,
                        into: FrameSlice {
                            offset: abi::UCONTEXT_LEN,
                            len: abi::FXSAVE_LEN,
                        },
                    }),
                }
            }
            SigreturnStage::LegacyFp => {
                let fpstate = abi::validate_ucontext(room).map_err(err)?;
                let abi::FpstatePlan::LegacyAt(fp_va) = fpstate else {
                    return Ok(SigreturnStep::Ready(RestoreVectors::Reset));
                };
                let legacy = room.slice(abi::UCONTEXT_LEN, abi::FXSAVE_LEN).ok_or(FAIL)?;
                match abi::inspect_fpstate_legacy(legacy, fp_va, bits).map_err(err)? {
                    abi::FpstateNeed::LegacyOnly => {
                        Ok(SigreturnStep::Ready(RestoreVectors::Legacy))
                    }
                    abi::FpstateNeed::ExtendedAt(tail_va) => Ok(SigreturnStep::ReadMore {
                        at: tail_va,
                        into: FrameSlice {
                            offset: abi::UCONTEXT_LEN + abi::FXSAVE_LEN,
                            len: abi::XSAVE_TAIL_LEN,
                        },
                    }),
                }
            }
            SigreturnStage::ExtendedFp => {
                let fpstate = abi::validate_ucontext(room).map_err(err)?;
                let abi::FpstatePlan::LegacyAt(fp_va) = fpstate else {
                    return Ok(SigreturnStep::Ready(RestoreVectors::Reset));
                };
                let whole = room
                    .slice(abi::UCONTEXT_LEN, abi::FPSTATE_LEN)
                    .ok_or(FAIL)?;
                match abi::validate_whole_fpstate(whole, fp_va, bits).map_err(err)? {
                    abi::FpstateMode::Reset => Ok(SigreturnStep::Ready(RestoreVectors::Reset)),
                    abi::FpstateMode::LegacyOnly => {
                        Ok(SigreturnStep::Ready(RestoreVectors::Legacy))
                    }
                    abi::FpstateMode::Extended => {
                        Ok(SigreturnStep::Ready(RestoreVectors::Extended))
                    }
                }
            }
        }
    }

    impl LinuxRegs for carrick_cpu_x86::Regs {
        type Cpu = X86_64;
        type Extra = carrick_cpu_x86::Extra;
        type CanLoad = MxcsrBits;
        const MACHINE: Machine = Machine::X86_64;
        const PLATFORM: &'static CStr = c"x86_64";
        const STOPPED_IN_A_CALL: StoppedInACall = StoppedInACall::ShowsTheCall;
        fn can() -> CpuCan {
            #[cfg(target_arch = "x86_64")]
            return CpuCan {
                first: Some(Word::from(u64::from(carrick_cpu_x86::features()))),
                second: None,
            };
            #[cfg(not(target_arch = "x86_64"))]
            CpuCan::default()
        }
        #[inline]
        fn call(&self) -> (Call, [Arg; 6]) {
            let args = [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9];
            carrick_linux_abi::x86_64::call(self.rax, args.map(Arg::new))
        }
        #[inline]
        fn number(&self) -> u32 {
            low_half(self.rax)
        }
        #[inline]
        fn feature(&self) -> Option<Feature> {
            carrick_linux_abi::x86_64::feature(self.rax)
        }
        fn answer(&mut self, a: Answer) {
            self.rax = a.register()
        }
        fn again(&mut self) {
            /// `syscall`, and there is no other way in.
            const ITS_LENGTH: u64 = 2;
            self.rip = self.rip.wrapping_sub(ITS_LENGTH)
        }
        fn moves_to(&mut self, stack: ChildStack) {
            if let Some(top) = stack.top() {
                self.rsp = top
            }
        }
        fn base(extra: &mut Self::Extra, which: SegmentBase) -> Option<Base<'_>> {
            let swapped = wrong!(FsAndGsAreSwapped);
            Some(Base(match which {
                SegmentBase::Fs if !swapped => &mut extra.fs_base,
                SegmentBase::Gs if swapped => &mut extra.fs_base,
                SegmentBase::Fs | SegmentBase::Gs => &mut extra.gs_base,
            }))
        }
        fn thread_pointer(extra: &mut Self::Extra, to: Arg) -> Result<(), Errno> {
            let to = to.address().ok_or(Errno::EPERM)?;
            extra.fs_base = to.get();
            Ok(())
        }
        fn sp(&self) -> Word {
            Word::from(self.rsp)
        }
        fn goes_on_at(&mut self, at: UserVa) {
            self.rip = at.get()
        }
        fn mistake(&self, trouble: Trouble, extra: &Self::Extra, before: LastFault) -> Mistake {
            mistake(self.rip.into(), trouble, extra.vectors(), before)
        }
        fn frame_below(chosen: ChosenStack) -> Option<FramePlaces> {
            abi::frame_below(chosen)
        }
        fn write_frame(
            &self,
            extra: &Self::Extra,
            inputs: &FrameInputs<'_>,
            into: FrameBuf<'_>,
        ) -> bool {
            let regs = save_regs(self);
            abi::write_frame(
                into,
                &abi::FrameData {
                    places: inputs.places,
                    restorer: inputs.restorer,
                    regs: &regs,
                    stack: inputs.stack,
                    mask: inputs.mask,
                    info: inputs.info,
                    fault: inputs.fault,
                    vectors: extra.vectors(),
                },
            )
        }
        fn begin_handler(&mut self, how: &Begins) {
            self.rdi = u64::from(how.signal.get());
            self.rsi = how.places.info.get();
            self.rdx = how.places.context.get();
            self.rax = 0;
            self.rsp = how.places.bottom.get();
            self.rip = how.handler.get();
            self.rflags &= !abi::ENTRY_CLEAR_RFLAGS;
        }
        fn reset_handler_extra(extra: &mut Self::Extra) {
            extra.reset_vectors();
        }
        fn sigreturn_context(&self) -> Option<SigreturnRead> {
            let at = UserVa::new(self.rsp)?;
            let last = self.rsp.checked_add((abi::UCONTEXT_LEN - 1) as u64)?;
            UserVa::new(last)?;
            Some(SigreturnRead {
                at,
                len: abi::UCONTEXT_LEN,
            })
        }
        fn can_load(extra: &Self::Extra) -> MxcsrBits {
            MxcsrBits::of(extra.vectors())
        }
        fn sigreturn_validate(
            stage: SigreturnStage,
            room: FrameView<'_>,
            bits: MxcsrBits,
        ) -> Result<SigreturnStep, SigreturnFailed> {
            validate_x86(stage, room, bits)
        }
        fn sigreturn_apply_regs(&mut self, room: FrameView<'_>) -> SigreturnReady {
            let uc = must(abi::read_ucontext(room), "already validated");
            let r = uc.regs;
            self.r8 = r.r8.get();
            self.r9 = r.r9.get();
            self.r10 = r.r10.get();
            self.r11 = r.r11.get();
            self.r12 = r.r12.get();
            self.r13 = r.r13.get();
            self.r14 = r.r14.get();
            self.r15 = r.r15.get();
            self.rdi = r.rdi.get();
            self.rsi = r.rsi.get();
            self.rbp = r.rbp.get();
            self.rbx = r.rbx.get();
            self.rdx = r.rdx.get();
            self.rax = r.rax.get();
            self.rcx = r.rcx.get();
            self.rsp = r.rsp.get();
            self.rip = r.rip.get();
            self.rflags = abi::restore_rflags(RegVal::new(self.rflags), r.eflags).get();
            SigreturnReady {
                mask: uc.mask,
                stack: uc.stack,
                restored_sp: r.rsp.word(),
            }
        }
        fn sigreturn_apply_extra(
            extra: &mut Self::Extra,
            room: FrameView<'_>,
            mode: RestoreVectors,
        ) {
            let (fp_mode, slice_len) = match mode {
                RestoreVectors::Reset => (abi::FpstateMode::Reset, 0),
                RestoreVectors::Legacy => (abi::FpstateMode::LegacyOnly, abi::FXSAVE_LEN),
                RestoreVectors::Extended => (abi::FpstateMode::Extended, abi::FPSTATE_LEN),
                RestoreVectors::Arm64(_) => return,
            };
            extra.set_vectors_with(|dst| {
                let view = room.slice(abi::UCONTEXT_LEN, slice_len).unwrap_or(room);
                abi::apply_fpstate(fp_mode, view, dst);
            });
        }
    }
}

#[cfg(any(target_arch = "aarch64", not(target_os = "none")))]
mod arm64_impl {
    use super::*;
    use carrick_linux_abi::{Aarch64, frame::aarch64 as abi};
    use carrick_wire::must;

    /// Is this about memory that the program reads or writes? The class of a syndrome says so: DDI 0601, `ESR_EL1`.
    const fn is_about_data(syndrome: Cause) -> bool {
        const DATA: u64 = 0x24;
        syndrome.0 >> 26 & 0x3f == DATA
    }
    /// The bits of a floating-point mistake are in the same places as in `FPSR`: DDI 0601, `ESR_EL1`, "ISS encoding for an exception from a
    /// trapped floating-point exception". *(Not asked: this needs a CPU that can do it, and most can't.)*
    fn code_of_a_float(syndrome: Cause) -> SigCode {
        let codes = [
            (1, SigCode::FPE_FLTINV),
            (1 << 1, SigCode::FPE_FLTDIV),
            (1 << 2, SigCode::FPE_FLTOVF),
            (1 << 3 | 1 << 7, SigCode::FPE_FLTUND),
            (1 << 4, SigCode::FPE_FLTRES),
        ];
        let found = codes.into_iter().find(|(bits, _)| syndrome.0 & bits != 0);
        found.map_or(SigCode::KERNEL, |(_, code)| code)
    }
    /// Which signal a mistake is on arm64, and what is behind it: see [`LinuxRegs::mistake`]. `at` is where the program is.
    ///
    /// A frame has a syndrome only if the mistake is about memory or alignment. After a breakpoint it still has the last one, and after any
    /// other mistake none *(record: `after_a_fault`)*.
    pub(super) fn mistake(at: Word, trouble: Trouble, before: LastFault) -> Mistake {
        let says_nothing = |signal, code, cause| Mistake {
            signal,
            code,
            address: at,
            shows: if wrong!(EachMistakeHasASyndrome) {
                LastFault {
                    cause,
                    address: Word::ZERO,
                }
            } else {
                LastFault::NONE
            },
        };
        /// What a syndrome says of an address outside of the program's half: nothing is there, at level 0 *(record: `after_a_fault`)*.
        const OUTSIDE: u64 = 0b00_0100;
        const NOT_ALLOWED: u64 = 0b0011;
        let because = |cause: Cause, why| Cause(cause.0 & !(0b1111 << 2) | why << 2);
        match trouble {
            Trouble::Memory { va, why, cause, .. } => {
                // Our tables may not have the page yet.
                let cause = if why == NoAccess::PageNotAllowed {
                    because(cause, NOT_ALLOWED)
                } else {
                    cause
                };
                Mistake::of_memory(va, why, cause)
            }
            // Linux says the same of a tree that is full *(asked once, a tmpfs)*.
            Trouble::PastTheEnd { va, cause, .. } | Trouble::NoRoom { va, cause, .. } => {
                Mistake::past_the_end(va, cause)
            }
            Trouble::Cpu(fault, cause) => match fault {
                // One fixed level for an address outside of the program's half, as Linux has it.
                UserFault::OutOfReach { va, .. } => {
                    let changed = if wrong!(AnotherLevelOutside) {
                        0b11_1100
                    } else {
                        0b11_1111
                    };
                    Mistake::out_of_reach(va, Cause(cause.0 & !changed | OUTSIDE))
                }
                UserFault::Unaligned { va } => {
                    // The others are the stack pointer and the program counter.
                    let its = va.map_or(Word::ZERO, Word::from);
                    Mistake {
                        signal: Signal::SIGBUS,
                        code: SigCode::BUS_ADRALN,
                        address: its,
                        shows: LastFault {
                            cause,
                            address: if is_about_data(cause) {
                                its
                            } else {
                                Word::ZERO
                            },
                        },
                    }
                }
                UserFault::Breakpoint => Mistake {
                    shows: if wrong!(ABreakpointIsTheLastFault) {
                        LastFault::NONE
                    } else {
                        before
                    },
                    ..says_nothing(Signal::SIGTRAP, SigCode::TRAP_BRKPT, cause)
                },
                UserFault::Step => says_nothing(Signal::SIGTRAP, SigCode::TRAP_TRACE, cause),
                UserFault::Float => says_nothing(Signal::SIGFPE, code_of_a_float(cause), cause),
                // The last three are x86-64's.
                UserFault::Undefined
                | UserFault::ReadsId(_)
                | UserFault::Divide
                | UserFault::GeneralProtection
                | UserFault::Stack => says_nothing(Signal::SIGILL, SigCode::ILL_ILLOPC, cause),
            },
        }
    }

    impl LinuxRegs for carrick_cpu_arm64::Regs {
        type Cpu = Aarch64;
        type Extra = carrick_cpu_arm64::Extra;
        type CanLoad = ();
        const MACHINE: Machine = Machine::AARCH64;
        const PLATFORM: &'static CStr = c"aarch64";
        const STOPPED_IN_A_CALL: StoppedInACall = StoppedInACall::ShowsNoCall;
        fn can() -> CpuCan {
            carrick_linux_abi::arm64_can()
        }
        fn hears(&mut self, asks: ReadsId) -> Heard {
            if wrong!(NoIdRegisterAnswers) {
                return Heard::Nothing;
            }
            let Some(answer) = carrick_linux_abi::arm64_id(asks.from) else {
                return Heard::Nothing;
            };
            self.has_read(asks, answer);
            Heard::Answer
        }
        #[inline]
        fn call(&self) -> (Call, [Arg; 6]) {
            let [x0, x1, x2, x3, x4, x5, _, _, x8, ..] = self.general;
            let args = [x0, x1, x2, x3, x4, x5];
            carrick_linux_abi::aarch64::call(x8, args.map(Arg::new))
        }
        #[inline]
        fn number(&self) -> u32 {
            let [_, _, _, _, _, _, _, _, x8, ..] = self.general;
            low_half(x8)
        }
        #[inline]
        fn feature(&self) -> Option<Feature> {
            let [_, _, _, _, _, _, _, _, x8, ..] = self.general;
            carrick_linux_abi::aarch64::feature(x8)
        }
        fn answer(&mut self, a: Answer) {
            let [x0, ..] = &mut self.general;
            *x0 = a.register()
        }
        fn again(&mut self) {
            /// `svc`, and there is no other way in.
            const ITS_LENGTH: u64 = 4;
            self.pc = self.pc.wrapping_sub(ITS_LENGTH)
        }
        fn moves_to(&mut self, stack: ChildStack) {
            if let Some(top) = stack.top() {
                self.sp = top
            }
        }
        fn base(_: &mut Self::Extra, _: SegmentBase) -> Option<Base<'_>> {
            None
        }
        fn thread_pointer(extra: &mut Self::Extra, to: Arg) -> Result<(), Errno> {
            extra.tpidr = to.any::<RegVal>().get();
            Ok(())
        }
        fn sp(&self) -> Word {
            Word::from(self.sp)
        }
        fn goes_on_at(&mut self, at: UserVa) {
            self.pc = at.get()
        }
        fn mistake(&self, trouble: Trouble, _: &Self::Extra, before: LastFault) -> Mistake {
            mistake(self.pc.into(), trouble, before)
        }
        fn frame_below(chosen: ChosenStack) -> Option<FramePlaces> {
            abi::frame_below(chosen)
        }
        fn write_frame(
            &self,
            extra: &Self::Extra,
            inputs: &FrameInputs<'_>,
            into: FrameBuf<'_>,
        ) -> bool {
            let regs = abi::RegsImage {
                general: self.general.map(RegVal::new),
                sp: RegVal::new(self.sp),
                pc: RegVal::new(self.pc),
                pstate: RegVal::new(self.flags),
            };
            abi::write_frame(
                into,
                &abi::FrameData {
                    regs: &regs,
                    stack: inputs.stack,
                    mask: inputs.mask,
                    info: inputs.info,
                    fault: inputs.fault,
                    vectors: &extra.vectors,
                    fpcr: RegVal::new(extra.fpcr),
                    fpsr: RegVal::new(extra.fpsr),
                },
            )
        }
        fn begin_handler(&mut self, how: &Begins) {
            self.general[0] = u64::from(how.signal.get());
            self.general[1] = how.places.info.get();
            self.general[2] = how.places.context.get();
            self.general[29] = how.places.extra.get();
            self.general[30] = how.restorer.get();
            self.sp = how.places.bottom.get();
            self.pc = how.handler.get();
            // arm64 Linux 7.0 keeps NZCV, v0..v31, fpcr, fpsr, and tpidr_el0 unchanged on entry;
            // only BTYPE (bits 11:10) is cleared for entering the handler entry point.
            const BRANCH_TYPE: u64 = 3 << 10;
            self.flags &= !BRANCH_TYPE;
        }
        fn reset_handler_extra(_: &mut Self::Extra) {
            // arm64 keeps vectors, fpcr, fpsr, and tpidr unchanged on handler entry.
        }
        fn sigreturn_context(&self) -> Option<SigreturnRead> {
            let start = self.sp.checked_add(abi::SIGINFO_LEN as u64)?;
            let at = UserVa::new(start)?;
            let last = start.checked_add((abi::UCONTEXT_LEN - 1) as u64)?;
            UserVa::new(last)?;
            Some(SigreturnRead {
                at,
                len: abi::UCONTEXT_LEN,
            })
        }
        /// Whatever a program writes into its vector registers, every CPU takes it.
        fn can_load(_: &Self::Extra) {}
        fn sigreturn_validate(
            stage: SigreturnStage,
            room: FrameView<'_>,
            (): (),
        ) -> Result<SigreturnStep, SigreturnFailed> {
            if stage != SigreturnStage::Context {
                return Err(SigreturnFailed { addr: Word::ZERO });
            }
            match abi::validate_ucontext(room) {
                Ok(fpsimd) => Ok(SigreturnStep::Ready(RestoreVectors::Arm64(fpsimd))),
                Err((_, addr)) => Err(SigreturnFailed { addr }),
            }
        }
        fn sigreturn_apply_regs(&mut self, room: FrameView<'_>) -> SigreturnReady {
            let meta = must(
                abi::read_ucontext_into(room, &mut self.general),
                "already validated",
            );
            self.sp = meta.sp.get();
            self.pc = meta.pc.get();
            self.flags = abi::restore_pstate(meta.pstate).get();
            SigreturnReady {
                mask: meta.mask,
                stack: meta.stack,
                restored_sp: meta.sp.word(),
            }
        }
        fn sigreturn_apply_extra(
            extra: &mut Self::Extra,
            room: FrameView<'_>,
            mode: RestoreVectors,
        ) {
            let RestoreVectors::Arm64(fpsimd) = mode else {
                return;
            };
            if let Some((fpcr, fpsr)) = abi::read_fpsimd(room, fpsimd, &mut extra.vectors) {
                extra.fpcr = fpcr.get();
                extra.fpsr = fpsr.get();
            }
        }
    }
}

#[cfg(test)]
mod tests;

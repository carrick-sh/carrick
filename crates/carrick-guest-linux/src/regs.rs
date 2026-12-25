//! Where each CPU keeps a call and its answer: syscall(2), "Architecture calling conventions".
//!
//! On x86-64 Linux, a program can also make a 32-bit call, with `int 0x80`. Here that is a fault: the CPU
//! layer lets a program through no gate but the breakpoint's.
use crate::Arg;
use carrick_arch::{Arch, ReadsId, UserRegs, UserVa};
use carrick_elf::Machine;
use carrick_linux_abi::{Answer, Call, ChildStack, Cpu, CpuCan, Errno, Feature, SegmentBase, Word};
use carrick_mem::Sys;
use carrick_wire::{low_half, wrong};
use core::ffi::CStr;

pub trait LinuxRegs: UserRegs {
    /// What else Linux does in a way of its own here.
    type Cpu: Cpu;
    /// What there is of a thread in the CPU beside these: [`Arch::Extra`].
    type Extra;
    /// Whose programs run here.
    const MACHINE: Machine;
    /// What Linux calls this CPU, in `AT_PLATFORM` and in uname(2).
    const PLATFORM: &'static CStr;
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
    /// The program goes on with its stack there. EINVAL is what `clone` says to a place that this CPU can't have one at:
    /// clone(2).
    fn moves_to(&mut self, stack: ChildStack) -> Result<(), Errno>;
    /// `None` if this CPU has no such thing. Then it hasn't got arch_prctl(2) either.
    fn base(extra: &mut Self::Extra, which: SegmentBase) -> Option<Base<'_>>;
    /// Where the program's stack is now. It can be any number.
    fn sp(&self) -> Word;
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
impl LinuxRegs for carrick_cpu_x86::Regs {
    type Cpu = carrick_linux_abi::X86_64;
    type Extra = carrick_cpu_x86::Extra;
    const MACHINE: Machine = Machine::X86_64;
    const PLATFORM: &'static CStr = c"x86_64";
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
    fn moves_to(&mut self, stack: ChildStack) -> Result<(), Errno> {
        if let Some(top) = stack.top() {
            self.rsp = top
        }
        Ok(())
    }
    fn base(extra: &mut Self::Extra, which: SegmentBase) -> Option<Base<'_>> {
        let swapped = wrong!(FsAndGsAreSwapped);
        Some(Base(match which {
            SegmentBase::Fs if !swapped => &mut extra.fs_base,
            SegmentBase::Gs if swapped => &mut extra.fs_base,
            SegmentBase::Fs | SegmentBase::Gs => &mut extra.gs_base,
        }))
    }
    fn sp(&self) -> Word {
        Word::from(self.rsp)
    }
}
#[cfg(any(target_arch = "aarch64", not(target_os = "none")))]
impl LinuxRegs for carrick_cpu_arm64::Regs {
    type Cpu = carrick_linux_abi::Aarch64;
    type Extra = carrick_cpu_arm64::Extra;
    const MACHINE: Machine = Machine::AARCH64;
    const PLATFORM: &'static CStr = c"aarch64";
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
    fn moves_to(&mut self, stack: ChildStack) -> Result<(), Errno> {
        if let Some(top) = stack.top() {
            if !top.is_multiple_of(16) {
                return Err(Errno::EINVAL);
            }
            self.sp = top
        }
        Ok(())
    }
    fn base(_: &mut Self::Extra, _: SegmentBase) -> Option<Base<'_>> {
        None
    }
    fn sp(&self) -> Word {
        Word::from(self.sp)
    }
}

//! Where each CPU keeps a call and its answer: syscall(2), "Architecture calling conventions".
//!
//! On x86-64 Linux, a program can also make a 32-bit call, with `int 0x80`. Here that is a fault: the CPU
//! layer lets a program through no gate but the breakpoint's.
use crate::Arg;
use carrick_arch::{Arch, UserRegs};
use carrick_elf::Machine;
use carrick_linux_abi::{Answer, Call, Cpu, Feature, Word};
use carrick_mem::Sys;
use core::ffi::CStr;

pub trait LinuxRegs: UserRegs {
    /// What else Linux does in a way of its own here.
    type Cpu: Cpu;
    /// Whose programs run here.
    const MACHINE: Machine;
    /// What Linux calls this CPU, in `AT_PLATFORM` and in uname(2).
    const PLATFORM: &'static CStr;
    /// What this CPU can do, for `AT_HWCAP`. `None` if nobody can say it, and then a program hears nothing.
    fn can() -> Option<Word>;
    /// The arguments are in the same order on both CPUs.
    ///
    /// Only for the door, once for each call, and `clippy.toml` sees to that. Each time gives six arguments that nobody
    /// has read yet.
    fn call(&self) -> (Call, [Arg; 6]);
    /// Whose that call is. `None` if every program has it, or if nobody knows it.
    fn feature(&self) -> Option<Feature>;
    fn answer(&mut self, a: Answer);
    /// Where the program's stack is now. It can be any number.
    fn sp(&self) -> Word;
}
/// The one that a program of this machine runs on.
pub(crate) type CpuOf<S> = <<<S as Sys>::A as Arch>::Regs as LinuxRegs>::Cpu;

#[cfg(any(target_arch = "x86_64", not(target_os = "none")))]
impl LinuxRegs for carrick_cpu_x86::Regs {
    type Cpu = carrick_linux_abi::X86_64;
    const MACHINE: Machine = Machine::X86_64;
    const PLATFORM: &'static CStr = c"x86_64";
    /// A program that asks the CPU itself hears the same.
    fn can() -> Option<Word> {
        #[cfg(target_arch = "x86_64")]
        return Some(Word::from(u64::from(carrick_cpu_x86::features())));
        #[cfg(not(target_arch = "x86_64"))]
        None
    }
    #[inline]
    fn call(&self) -> (Call, [Arg; 6]) {
        let args = [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9];
        carrick_linux_abi::x86_64::call(self.rax, args.map(Arg::new))
    }
    #[inline]
    fn feature(&self) -> Option<Feature> {
        carrick_linux_abi::x86_64::feature(self.rax)
    }
    fn answer(&mut self, a: Answer) {
        self.rax = a.register()
    }
    fn sp(&self) -> Word {
        Word::from(self.rsp)
    }
}
#[cfg(any(target_arch = "aarch64", not(target_os = "none")))]
impl LinuxRegs for carrick_cpu_arm64::Regs {
    type Cpu = carrick_linux_abi::Aarch64;
    const MACHINE: Machine = Machine::AARCH64;
    const PLATFORM: &'static CStr = c"aarch64";
    /// Which of its features a program sees, and how it asks for them, is decided first: #4711.
    fn can() -> Option<Word> {
        None
    }
    #[inline]
    fn call(&self) -> (Call, [Arg; 6]) {
        let [x0, x1, x2, x3, x4, x5, _, _, x8, ..] = self.general;
        let args = [x0, x1, x2, x3, x4, x5];
        carrick_linux_abi::aarch64::call(x8, args.map(Arg::new))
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
    fn sp(&self) -> Word {
        Word::from(self.sp)
    }
}

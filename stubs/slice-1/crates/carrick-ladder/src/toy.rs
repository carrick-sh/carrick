//! A second personality, with three calls: write a line, exit, and start a program. It shows that
//! nothing in the core belongs to Linux.
#[cfg(not(target_os = "none"))]
use crate::fake_cpu::FakeRegs;
use carrick_arch::{Arch, PAGE, Pages, Rights, UserRegs, UserVa, VaRange};
use carrick_kernel::*;
use carrick_mem::*;
use carrick_sync::{Alerts, At, Drain, Ended, Top, Until};
use carrick_wire::{End, How, PersonalityName, Racy, StartError};
use core::fmt::Write;

pub const TOY: PersonalityName = PersonalityName::new("toy");

pub const WRITE_LINE: u64 = 1;
pub const EXIT: u64 = 2;
pub const START: u64 = 3;
/// Bytes in a toy program. They cross the kernel's stack, which is small.
pub const MAX_CODE: usize = 256;

/// Where a toy program keeps a call's number and arguments. Each CPU's registers say.
pub trait ToyRegs: UserRegs {
    fn call(&self) -> [u64; 3];
    fn answer(&mut self, value: u64);
}
#[cfg(not(target_os = "none"))]
impl ToyRegs for FakeRegs {
    fn call(&self) -> [u64; 3] {
        self.call
    }
    fn answer(&mut self, value: u64) {
        self.call[0] = value
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl ToyRegs for carrick_cpu_x86::Regs {
    fn call(&self) -> [u64; 3] {
        [self.rax, self.rdi, self.rsi]
    }
    fn answer(&mut self, value: u64) {
        self.rax = value
    }
}
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
impl ToyRegs for carrick_cpu_arm64::Regs {
    fn call(&self) -> [u64; 3] {
        [self.general[8], self.general[0], self.general[1]]
    }
    fn answer(&mut self, value: u64) {
        self.general[0] = value
    }
}

/// The toy's error codes. They count down from the top, so a program can tell them from a length.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    NoSuchCall = u64::MAX,
    BadAddress = u64::MAX - 1,
    NoOutput = u64::MAX - 2,
    NoMemory = u64::MAX - 3,
    NoStart = u64::MAX - 4,
}
/// Why a call returned early. A dying thread gets no answer, because nobody will read it.
enum Early {
    Refused(Refusal),
    Dying,
}
impl From<Refusal> for Early {
    fn from(r: Refusal) -> Self {
        Early::Refused(r)
    }
}
impl From<NoMemory> for Early {
    fn from(_: NoMemory) -> Self {
        Early::Refused(Refusal::NoMemory)
    }
}
impl From<Ended> for Early {
    fn from(e: Ended) -> Self {
        match e {
            // The toy accepts no alerts and sets no deadlines.
            Ended::Killed(_) | Ended::Attention(_) | Ended::TimedOut => Early::Dying,
        }
    }
}
impl From<StreamEnd> for Early {
    fn from(e: StreamEnd) -> Self {
        match e {
            StreamEnd::Ended(e) => e.into(),
            StreamEnd::Fault => Early::Refused(Refusal::BadAddress),
            StreamEnd::Host(_) => Early::Refused(Refusal::NoOutput),
        }
    }
}

pub struct Toy<S: Sys> {
    threads: Pool<ToyThread<S>>,
    processes: Pool<ToyProcess<S>>,
}
impl<S: Sys> Toy<S> {
    pub fn new() -> Self {
        Toy {
            threads: Pool::new::<S>(),
            processes: Pool::new::<S>(),
        }
    }
}
impl<S: Sys> Default for Toy<S> {
    fn default() -> Self {
        Self::new()
    }
}
impl<S: Sys> Personality<S> for Toy<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn name(&self) -> PersonalityName {
        TOY
    }
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let process = Ref::new(
            at,
            &self.processes,
            ToyProcess {
                stdio: what.stdio.clone(),
            },
        )?;
        let thread = Ref::new(
            at,
            &self.threads,
            ToyThread {
                process: process.clone(),
            },
        )?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<S>),
            thread: as_dyn!(thread, dyn ThreadRole<S>),
        })
    }
    /// The payload is code, which runs from its first byte.
    fn load(&self, cx: &mut Cx<'_, S>, what: &Launch<S>) -> Result<(), StartError> {
        let space = &cx.space;
        let mut page = || {
            let rights = Rights {
                write: true,
                execute: false,
            };
            let m = NewMapping {
                at: None,
                pages: Pages(1),
                rights,
                what: Mapped::Private(None),
            };
            space
                .map(&mut cx.at, &cx.me, m)
                .or(Err(StartError::NoMemory))
        };
        let (code, stack) = (page()?, page()?);

        let mut copy = [0; MAX_CODE];
        let copy = copy
            .get_mut(..what.payload.len())
            .ok_or(StartError::BadProgram)?;
        copy.copy_from_slice(&what.payload);
        let to = UserRange::new(code.get(), copy.len()).ok_or(StartError::BadProgram)?;
        Transfer::new(space, to)
            .put(&mut cx.at, &cx.me, &Racy::of(copy))
            .or(Err(StartError::Killed))?;
        let run = Some(Rights {
            write: false,
            execute: true,
        });
        space
            .protect(
                &mut cx.at,
                &cx.me,
                VaRange {
                    start: code,
                    pages: Pages(1),
                },
                run,
            )
            .or(Err(StartError::NoMemory))?;

        let top = UserVa::new(stack.get() + PAGE as u64).ok_or(StartError::BadProgram)?;
        *cx.regs() = UserRegs::start(code, top);
        Ok(())
    }
}

struct ToyThread<S: Sys> {
    process: Ref<ToyProcess<S>>,
}
impl<S: Sys> Pooled for ToyThread<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> ToyThread<S> {
    fn write_line(&self, cx: &mut Cx<'_, S>, line: UserRange) -> Result<u64, Early> {
        let out = self.process.stdio[1].as_ref().ok_or(Refusal::NoOutput)?;
        let mut from = Transfer::new(&cx.space, line);
        let mut done = 0;
        while from.left() > 0 {
            done += out.write(&mut cx.at, &cx.me, &mut from, Until::default())?;
        }
        Ok(done as u64)
    }
    /// The program is code in the caller's memory. Returns its exit code once it has ended.
    fn start(&self, cx: &mut Cx<'_, S>, program: UserRange) -> Result<u64, Early> {
        let mut from = Transfer::new(&cx.space, program);
        let mut code = [0; MAX_CODE];
        let code = code.get_mut(..from.left()).ok_or(Refusal::NoStart)?;
        from.get(&mut cx.at, &cx.me, &Racy::of(code))
            .map_err(StreamEnd::from)?;
        let payload = Bytes::new(&mut cx.at, code)?;
        let stdio = self.process.stdio.clone();
        let child = cx
            .kernel()
            .launch(
                &mut cx.at,
                Launch {
                    personality: TOY,
                    payload,
                    stdio,
                },
            )
            .or(Err(Refusal::NoStart))?;
        let end = child.closed(&mut cx.at, &cx.me, Until::default())?;
        Ok(end.code.into())
    }
}
impl<S: Sys> ThreadRole<S> for ToyThread<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let [call, a, b] = cx.regs().call();
        let range = UserRange::new(a, b as usize).ok_or(Early::Refused(Refusal::BadAddress));
        let answer = match call {
            WRITE_LINE => range.and_then(|line| self.write_line(cx, line)),
            EXIT => {
                return cx.end_process(End {
                    how: How::Exited,
                    code: a as u32,
                });
            }
            START => range.and_then(|program| self.start(cx, program)),
            _ => Err(Early::Refused(Refusal::NoSuchCall)),
        };
        match answer {
            Ok(n) => cx.regs().answer(n),
            Err(Early::Refused(why)) => cx.regs().answer(why as u64),
            Err(Early::Dying) => {}
        }
    }
    fn trouble(&self, cx: &mut Cx<'_, S>, _: Trouble) {
        cx.end_process(End {
            how: How::Faulted,
            code: 0,
        })
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        unreachable!("the toy posts no alerts")
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}

struct ToyProcess<S: Sys> {
    stdio: [Option<Ref<Stream<S>>>; 3],
}
impl<S: Sys> Pooled for ToyProcess<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> ProcessRole<S> for ToyProcess<S> {
    fn ending(&self, _: &mut LastOut<'_, S>, _: End) {}
    /// A toy program can't be asked, only killed.
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, out: &mut StallReport) {
        // A report that is full has no room to say so.
        let _ = out.write_str("a toy process");
    }
}

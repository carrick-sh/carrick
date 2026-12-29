//! rseq(2): on which CPU a thread runs, in its program's own memory, and what becomes of a few instructions that it wanted to do in one
//! go. There is no man page for it. `rseq` in `carrick-ladder` has asked Linux 7.0.
//!
//! The record is looked at when the thread goes back to its own code behind another turn of its CPU, and before a handler begins. Behind a
//! call it's only written to, and only on another CPU.
use crate::{
    LinuxRegs, NotCopied, Place,
    args::named_there,
    arguments,
    linux::{Early, LinuxThread},
    signal,
};
use carrick_arch::{Arch, UserRegs, UserVa};
use carrick_kernel::{Cx, LeftAt};
use carrick_linux_abi::{
    CpuNumber, Errno, RegVal, RseqArea, RseqAsks, RseqCpus, RseqLen, RseqPlace, RseqSequence,
    RseqSignature, Signal, Status, Word,
};
use carrick_mem::Sys;
use carrick_sync::AtomU64;
use carrick_wire::wrong;
use core::sync::atomic::Ordering::Relaxed;

/// What a thread has registered. Only the thread itself uses it, so nobody needs a lock, and each of these is a plain number.
pub(crate) struct OfThread<S: Sys> {
    /// Where the record is, or 0 if there is none.
    at: S::U64,
    len: S::U64,
    signature: S::U64,
    /// The number of the CPU that the record says, or [`NONE`].
    cpu: S::U64,
}
/// No CPU has this number.
const NONE: u64 = u64::MAX;
/// One look at it.
#[derive(Clone, Copy)]
struct Registered {
    at: UserVa,
    /// Bare: as [`RseqLen::get`] has it.
    len: u64,
    /// Bare: as [`RseqSignature::get`] has it.
    signature: u64,
}
impl<S: Sys> OfThread<S> {
    pub(crate) fn none() -> Self {
        OfThread::new(None)
    }
    /// The record says nothing yet.
    fn new(what: Option<Registered>) -> Self {
        let (at, len, signature) =
            what.map_or((0, 0, 0), |its| (its.at.get(), its.len, its.signature));
        OfThread {
            at: S::U64::new(at),
            len: S::U64::new(len),
            signature: S::U64::new(signature),
            cpu: S::U64::new(NONE),
        }
    }
    /// For a child that has a copy of the memory. It writes its own CPU there before its program begins.
    pub(crate) fn copy(&self) -> Self {
        OfThread::new(self.registered())
    }
    /// The memory where it was has gone.
    pub(crate) fn begin_again(&self) {
        if !wrong!(ANewProgramHasTheOldRecord) {
            self.at.store(0, Relaxed)
        }
    }
    fn registered(&self) -> Option<Registered> {
        let at = self.at.load(Relaxed);
        if at == 0 {
            return None;
        }
        Some(Registered {
            at: UserVa::new(at)?,
            len: self.len.load(Relaxed),
            signature: self.signature.load(Relaxed),
        })
    }
    /// Whether the record says another CPU than this one, or none yet.
    fn is_elsewhere(&self, here: CpuNumber) -> bool {
        let said = self.cpu.load(Relaxed);
        said != u64::from(here.0) && (said == NONE || !wrong!(AStaleCpu))
    }
    fn registers(&self, what: Registered, cpu: CpuNumber) {
        self.len.store(what.len, Relaxed);
        self.signature.store(what.signature, Relaxed);
        self.cpu.store(cpu.0.into(), Relaxed);
        self.at.store(what.at.get(), Relaxed)
    }
}
impl Registered {
    fn place(&self) -> Place<RseqArea> {
        Place::of_a_thread(self.at)
    }
    /// What is wrong if a program asks for this once more, or wants it to go. The place and the size come before the signature.
    fn is(&self, area: Word, len: RseqLen, signature: RseqSignature) -> Result<(), Errno> {
        if area.user_va() != Some(self.at) || u64::from(len.get()) != self.len {
            return Err(Errno::EINVAL);
        }
        if u64::from(signature.get()) != self.signature {
            return Err(Errno::EPERM);
        }
        Ok(())
    }
}
arguments! {
    pub(crate) struct RseqArgs {
        area: Word,
        len: RseqLen,
        flags: RseqAsks | EINVAL,
        signature: RseqSignature,
    }
}
/// rseq(2): the thread's record is there from now on, or it's there no more. Only a write can say EFAULT, so that comes last. Whoever takes back one
/// that it can't write to ends.
pub(crate) fn rseq<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: RseqArgs,
) -> Result<(), Early> {
    let asks = args.flags.read()?;
    let (area, len, signature) = (args.area.read(), args.len.read(), args.signature.read());
    let old = me.rseq.registered();
    match (asks, old) {
        (RseqAsks::Unregister, None) => Err(Errno::EINVAL.into()),
        (RseqAsks::Unregister, Some(old)) => {
            old.is(area, len, signature)?;
            let done = old
                .place()
                .runs_on(cx, RseqCpus::NOWHERE, RseqPlace::NOWHERE);
            // A record that it can't write to any more is a broken one here too, as in Linux 7.0. 6.12 says EFAULT.
            if wrong!(GoesWithAnAnswer) {
                done?
            } else if !goes_on(cx, me, done) {
                return Err(NotCopied::Dying.into());
            }
            me.rseq.at.store(0, Relaxed);
            Ok(())
        }
        (RseqAsks::Register, Some(old)) => {
            old.is(area, len, signature)?;
            Err(Errno::EBUSY.into())
        }
        (RseqAsks::Register, None) => {
            if !len.fits_at(area) {
                return Err(Errno::EINVAL.into());
            }
            let new = Registered {
                at: area.user_va().ok_or(Errno::EFAULT)?,
                len: len.get().into(),
                signature: signature.get().into(),
            };
            new.place().is_in_no_sequence(cx)?;
            // If it sleeps for a page and is on another CPU then, `comes_back` sees to that on its way out.
            let cpu = CpuNumber(cx.cpu().0);
            says(cx, &new, cpu)?;
            me.rseq.registers(new, cpu);
            Ok(())
        }
    }
}
fn says<S: Sys>(cx: &mut Cx<'_, S>, its: &Registered, cpu: CpuNumber) -> Result<(), NotCopied> {
    its.place()
        .runs_on(cx, RseqCpus::on(cpu), RseqPlace::on(cpu))
}

/// A child has had this memory for itself, and may have registered the very same place: then its CPU is there. So the thread's own is
/// written again at once, as on Linux. The thread may have come back to the CPU that it had, and then nothing else would do it.
pub(crate) fn has_its_memory_back<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
) -> Result<(), Early> {
    let Some(its) = me.rseq.registered() else {
        return Ok(());
    };
    if wrong!(AChildsNumberStays) {
        return Ok(());
    }
    // If this sleeps for a page and is on another CPU then, `comes_back` sees to that, because this is the number that is there.
    let cpu = CpuNumber(cx.cpu().0);
    let done = says(cx, &its, cpu);
    if !goes_on(cx, me, done) {
        return Err(NotCopied::Dying.into());
    }
    me.rseq.cpu.store(cpu.0.into(), Relaxed);
    Ok(())
}
/// The thread has got a CPU since its program last ran. This may sleep for a page, and the thread may be on yet another CPU then. The
/// kernel calls this again in that case. The answer is whether there was anything to do.
///
/// Only a thread that was in its own code can be in the middle of a sequence. So nobody reads the record of one that made a call, and
/// it goes on behind that, as on Linux 7.0.
#[inline]
pub(crate) fn comes_back<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, left_at: LeftAt) -> bool
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let Some(its) = me.rseq.registered() else {
        return false;
    };
    let is_elsewhere = me.rseq.is_elsewhere(CpuNumber(cx.cpu().0));
    if left_at == LeftAt::ACall && !is_elsewhere {
        return false;
    }
    let done = looks(cx, me, &its, left_at);
    goes_on(cx, me, done);
    true
}
/// A handler begins next, and its frame keeps where the program goes on then. So a sequence ends before that. The answer is whether the
/// program goes on at all.
pub(crate) fn before_a_handler<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> bool
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let Some(its) = me.rseq.registered() else {
        return true;
    };
    let done = leaves_its_sequence(cx, &its);
    goes_on(cx, me, done)
}
fn looks<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    its: &Registered,
    left_at: LeftAt,
) -> Result<(), NotCopied>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    if left_at == LeftAt::AnyPlace || wrong!(ACallEndsItToo) {
        leaves_its_sequence(cx, its)?
    }
    let cpu = CpuNumber(cx.cpu().0);
    if !me.rseq.is_elsewhere(cpu) {
        return Ok(());
    }
    says(cx, its, cpu)?;
    // Only now: if the write has slept, the thread may be elsewhere, and this is the number that is there.
    me.rseq.cpu.store(cpu.0.into(), Relaxed);
    Ok(())
}
/// If the thread is in the middle of a sequence, it goes on where that says. The program can have written anything at all there, so all of
/// it is read once, and then checked.
fn leaves_its_sequence<S: Sys>(cx: &mut Cx<'_, S>, its: &Registered) -> Result<(), NotCopied>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let which = its.place().sequence(cx)?;
    if which == Word::ZERO {
        return Ok(());
    }
    let sequence = named_there::<RseqSequence>(which).get(cx)?;
    if !wrong!(TheNameStays) {
        its.place().is_in_no_sequence(cx)?
    }
    if !sequence.has(RegVal::new(cx.regs().pc())) || wrong!(NobodyIsSentBack) {
        return Ok(());
    }
    // The signature alone doesn't say that a program can go on there: behind the last page of a program there is none, and the page itself
    // can end with one.
    let Some(to) = sequence.goes_on() else {
        return if wrong!(AnyPlaceWillDo) {
            Ok(())
        } else {
            Err(NotCopied::Fault)
        };
    };
    let signature = named_there::<RseqSignature>(sequence.signature()).get(cx)?;
    if u64::from(signature.get()) != its.signature && !wrong!(AnySignatureWillDo) {
        return Err(NotCopied::Fault);
    }
    cx.regs().goes_on_at(to);
    Ok(())
}
/// A program with a broken record or sequence ends with SIGSEGV, at once and whatever it does with that signal: nobody can say where it
/// should go on. Linux lets a handler run once before that, but doesn't promise it: `docs/linux.md`. A signal that was about to be
/// delivered ends with the program.
fn goes_on<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, done: Result<(), NotCopied>) -> bool {
    match done {
        Ok(()) => true,
        Err(NotCopied::Fault) if wrong!(ABrokenSequenceIsForgotten) => true,
        Err(NotCopied::Fault) => {
            panic!("M5486 rseq {:x?}", cx.regs());
            #[allow(unreachable_code)]
            signal::leaves_no_core(cx, me, Signal::SIGSEGV);
            cx.end_process(Status::Signalled(Signal::SIGSEGV).into());
            false
        }
        Err(NotCopied::Dying) => false,
    }
}

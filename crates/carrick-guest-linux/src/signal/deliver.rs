//! Signal handler delivery on the way out and `rt_sigreturn`.
//!
//! Each thread allocates at most one buffer (`FrameRoom`, sized to `Cpu::FRAME_ROOM`) when
//! its first handler runs or it first calls `rt_sigreturn`, and keeps it until exit or `execve`
//! (never copied on `fork`). It lies in pieces of at most a page, because two free frames side by side are often not there. No lock is held across user-memory access, and no full frame lives
//! on the kernel stack.
use super::{
    InAFrame, Leaving, leaves_no_core, next_on_the_way_out,
    state::{Taken, TakenInfo},
};
use crate::{
    Begins, CpuOf, FrameInputs, LinuxRegs, RestoreVectors, SigreturnFailed, SigreturnStage,
    SigreturnStep,
    linux::{Early, LinuxThread},
    regs::FrameSlice,
    rseq,
};
use carrick_arch::{Arch, PAGE, UserVa};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    AltstackRestoreCheck, Cpu, FrameBuf, FrameView, HandlerEntry, RegVal, RestorerPolicy,
    SigActionFlag, SigCode, Signal, StackChoice, Status, Word, choose_stack,
};
use carrick_mem::{AccessError, Array, Space, Sys, TakeError, Transfer, UserRange};
use carrick_sync::{At, Current, Top};
use carrick_wire::{Noted, Racy, check, must, wrong};

/// Per-thread buffer holding one serialized signal frame. On arm64 that is longer than a page.
pub(super) struct FrameRoom<S: Sys> {
    /// Bare: the bytes of a frame, a page of them or all if it's shorter.
    first: Array<u8, S>,
    /// Bare: the bytes that go on behind `first`. Often there are none.
    rest: Array<u8, S>,
}
impl<S: Sys> FrameRoom<S> {
    /// Room for a frame, all of it 0, or for nothing.
    ///
    /// Bare: `len` is a count of bytes.
    fn new(at: &mut At<'_, Top>, len: usize) -> Result<Self, TakeError> {
        let (first, rest) = if wrong!(AFrameLiesInOnePiece) {
            (len.max(PAGE + 1), 0)
        } else {
            (len.min(PAGE), len.saturating_sub(PAGE))
        };
        check(rest <= PAGE, "a frame is at most two pages long");
        let mut zeros = |len| {
            let mut piece = Array::new();
            if wrong!(AFramesRoomCanDoWithout) {
                piece.reserve(at, len)?
            }
            piece.reserve_needed(at, len)?;
            for _ in 0..len {
                must(piece.push(0).ok(), "reserved for a whole piece");
            }
            Ok::<_, TakeError>(piece)
        };
        Ok(FrameRoom {
            first: zeros(first)?,
            rest: zeros(rest)?,
        })
    }
    fn buf(&mut self) -> FrameBuf<'_> {
        FrameBuf::in_two(&mut self.first, &mut self.rest)
    }
    fn view(&self) -> FrameView<'_> {
        FrameView::in_two(&self.first, &self.rest)
    }
    /// That part of it, in the order in which it's copied.
    fn part(&mut self, slice: FrameSlice) -> [Racy<'_>; 2] {
        let part = self.buf().part(slice.offset, slice.len);
        let [first, rest] = must(part, "it's a part of the room").map(Racy::of);
        if wrong!(TheEndOfAFrameStaysBehind) {
            return [first, Racy::of(&mut [])];
        }
        [first, rest]
    }
    /// Copies `slice` of it into user memory.
    fn write_to(
        &mut self,
        (space, at, me): Program<'_, '_, S>,
        to: UserVa,
        slice: FrameSlice,
    ) -> Result<(), AccessError> {
        let mut to = Transfer::new(space, frame_range(to, slice));
        let mut pieces = self.part(slice).into_iter();
        pieces.try_for_each(|piece| to.put(at, me, &piece))
    }
    /// Copies `slice` of it once from user memory.
    fn read_from(
        &mut self,
        (space, at, me): Program<'_, '_, S>,
        from: UserVa,
        slice: FrameSlice,
    ) -> Result<(), AccessError> {
        let mut from = Transfer::new(space, frame_range(from, slice));
        let mut pieces = self.part(slice).into_iter();
        pieces.try_for_each(|piece| from.get(at, me, &piece))
    }
}
/// Whose memory a frame is in, and the CPU that copies it.
type Program<'a, 'b, S> = (&'a Space<S>, &'a mut At<'b, Top>, &'a Current<'a, S>);

/// Ends the process immediately with `SIGSEGV` (used on frame-buffer OOM or stack page OOM).
fn end_with_sigsegv<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) {
    if wrong!(NobodyHearsOfALostFrame) {
        return;
    }
    S::notes(Noted::NoFrame);
    leaves_no_core(cx, me, Signal::SIGSEGV);
    cx.end_process(Status::Signalled(Signal::SIGSEGV).into());
}

/// There was no room for a frame. Its process ends of that, but never because this thread was killed while it waited for memory:
/// if a sibling's `execve(2)` did that, the process goes on with the new program.
fn has_no_room<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, why: TakeError) {
    match why {
        TakeError::Killed(_) if !wrong!(AKilledFrameEndsTheProcess) => {}
        TakeError::NoMemory | TakeError::Killed(_) => end_with_sigsegv(cx, me),
    }
}

/// Takes the thread's frame buffer, lazily allocating it on first use.
fn take_room<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<FrameRoom<S>, TakeError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    if let Some(room) = me.signal.take_room(&mut cx.at) {
        return Ok(room);
    }
    FrameRoom::new(&mut cx.at, CpuOf::<S>::FRAME_ROOM)
}

/// Builds a validated `UserRange` for signal frame delivery or `rt_sigreturn` (addresses come
/// from CPU stack/frame registers validated by `carrick-linux-abi::frame`, not syscall arguments).
#[expect(
    clippy::disallowed_methods,
    reason = "signal frame and rt_sigreturn ranges come from validated CPU stack/frame registers, not syscall arguments"
)]
fn frame_range(at: UserVa, slice: FrameSlice) -> UserRange {
    must(
        UserRange::new(at.get(), slice.len),
        "signal frame range validated in user half",
    )
}

/// Delivers all pending unblocked signals on the way back to user mode (`ThreadRole::attention`).
///
/// If the process has to stand still, the thread does so first, and as often as that comes again.
///
/// Takes one signal after the other until none remains unblocked (or the process ends). If a
/// frame cannot be built or written, delivers `SIGSEGV` (`SI_KERNEL`, address 0) keeping the
/// pre-signal mask intact; if `SIGSEGV` itself fails or has no usable handler, ends the process.
pub(crate) fn on_the_way_out<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>)
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    loop {
        // Its process has ended.
        let Ok(next) = next_on_the_way_out(cx, me) else {
            return;
        };
        match next {
            Leaving::Nothing => return,
            Leaving::Ends(signal) => return leaves_no_core(cx, me, signal),
            Leaving::Runs(_) if wrong!(AHandlerNeverRuns) => return,
            // Before its frame: that keeps where the program goes on.
            Leaving::Runs(_) if !wrong!(SignalSkipsRseq) && !rseq::before_a_handler(cx, me) => {
                return;
            }
            Leaving::Runs(taken) => {
                if !deliver_one(cx, me, taken) {
                    return;
                }
            }
        }
    }
}

enum DeliverOutcome {
    Delivered,
    Stop,
    ForceSegv,
}

/// Serializes `current`'s frame into `room` and copies it to user memory with no lock held.
fn write_signal_frame<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    current: &Taken,
    places: carrick_linux_abi::FramePlaces,
    says: InAFrame,
    frame_mask: carrick_linux_abi::SignalSet,
    mut room: FrameRoom<S>,
) -> DeliverOutcome
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let saved_regs = cx.regs().clone();
    let siginfo = current.info.to_siginfo(current.signal);
    let inputs = FrameInputs {
        places,
        restorer: current.action.restorer,
        stack: says.stack,
        mask: frame_mask,
        info: &siginfo,
        fault: says.fault,
    };
    let mut built = false;
    cx.extra(|extra| {
        built = saved_regs.write_frame(extra, &inputs, room.buf());
    });
    check(built, "frame room holds a complete frame");

    let copied = room.write_to(
        (&cx.space, &mut cx.at, &cx.me),
        places.bottom,
        FrameSlice {
            offset: 0,
            len: places.len,
        },
    );
    me.signal.put_room(&mut cx.at, room);
    match copied {
        Ok(()) => DeliverOutcome::Delivered,
        Err(AccessError::Killed(_)) => DeliverOutcome::Stop,
        Err(AccessError::NoMemory) => {
            end_with_sigsegv(cx, me);
            DeliverOutcome::Stop
        }
        Err(AccessError::Fault { .. }) => DeliverOutcome::ForceSegv,
    }
}

/// Where its handler goes when it's done. `None` if there is no such place.
fn way_back_of<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, current: &Taken) -> Option<RegVal>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    if current.action.flags.has(SigActionFlag::RESTORER) {
        return Some(current.action.restorer_reg());
    }
    match CpuOf::<S>::RESTORER_POLICY {
        _ if wrong!(EveryActionHasARestorer) => Some(current.action.restorer_reg()),
        RestorerPolicy::FaultWithout => None,
        RestorerPolicy::WayBack => {
            let its = me.about().way_back(&mut cx.at);
            Some(RegVal::new(
                must(its, "each program has one from its start").get(),
            ))
        }
    }
}

/// Attempts to deliver `current` once; returns `ForceSegv` if frame setup or user write faults.
fn try_deliver_one<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    current: &Taken,
) -> DeliverOutcome
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let Some(restorer) = way_back_of(cx, me, current) else {
        return DeliverOutcome::ForceSegv;
    };
    let Some(handler_va) = current.action.handler.user_va() else {
        return DeliverOutcome::ForceSegv;
    };
    let room = match take_room(cx, me) {
        Ok(room) => room,
        Err(why) => {
            has_no_room(cx, me, why);
            return DeliverOutcome::Stop;
        }
    };
    let its = me.signal.for_a_frame(&mut cx.at);
    let alt = its.stack;
    let current_sp = cx.regs().sp();
    let stack_choice = if current.action.flags.has(SigActionFlag::ONSTACK) {
        StackChoice::Alternate
    } else {
        StackChoice::Current
    };
    let places =
        choose_stack(current_sp, alt, stack_choice).and_then(<S::A as Arch>::Regs::frame_below);
    let Some(places) = places else {
        me.signal.put_room(&mut cx.at, room);
        return DeliverOutcome::ForceSegv;
    };
    let frame_mask = me.signals().frame_mask(&mut cx.at);
    if wrong!(TheMaskChangesBeforeTheFrame) {
        me.signals()
            .apply_handler_mask(&mut cx.at, current.signal, &current.action);
    }
    let outcome = write_signal_frame(
        cx,
        me,
        current,
        places,
        // Not what `sigaltstack` would say here: a frame doesn't tell whether its thread is on that stack. `other_stack` has asked.
        if wrong!(AFrameSaysWhereItIs) {
            InAFrame {
                stack: alt.seen_from(current_sp),
                ..its
            }
        } else {
            its
        },
        frame_mask,
        room,
    );
    if !matches!(outcome, DeliverOutcome::Delivered) {
        return outcome;
    }
    if !wrong!(TheMaskChangesBeforeTheFrame) {
        me.signals()
            .apply_handler_mask(&mut cx.at, current.signal, &current.action);
    }
    if alt.is_autodisarm() && !alt.is_disabled() && !wrong!(TheOtherStackStaysSet) {
        me.signal.disarm_stack(&mut cx.at);
    }
    let how = Begins {
        signal: current.signal,
        handler: handler_va,
        restorer,
        places,
    };
    cx.regs().begin_handler(&how);
    if CpuOf::<S>::HANDLER_ENTRY == HandlerEntry::ResetVectorsAndDirection
        && !wrong!(TheHandlerHasOldVectors)
    {
        cx.extra(<S::A as Arch>::Regs::reset_handler_extra);
    }
    DeliverOutcome::Delivered
}

/// Delivers one taken signal (falling back to a forced `SIGSEGV` handler if its frame fails).
/// Returns `true` if the thread stays alive and may check for more signals, `false` if it ended
/// before a handler could run.
fn deliver_one<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, mut current: Taken) -> bool
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    loop {
        match try_deliver_one(cx, me, &current) {
            DeliverOutcome::Delivered => return true,
            DeliverOutcome::Stop => return false,
            DeliverOutcome::ForceSegv => {
                let process = cx.process();
                match me.signals().force_sigsegv(
                    &mut cx.at,
                    process,
                    Some(current.signal),
                    SigCode::KERNEL,
                    Word::ZERO,
                ) {
                    Some(segv) => current = segv,
                    None => {
                        leaves_no_core(cx, me, Signal::SIGSEGV);
                        return false;
                    }
                }
            }
        }
    }
}

/// Queues `SIGSEGV` for a failed `rt_sigreturn` read or validation, or ends the process if none runs.
fn sigreturn_fault<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, addr: Word) -> Early
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let info = TakenInfo::Fault {
        code: CpuOf::<S>::SIGRETURN_FAULT_CODE,
        addr,
    };
    let (process, thread) = (cx.process(), cx.thread());
    if me
        .signals()
        .queues_a_mistake(&mut cx.at, process, thread, Signal::SIGSEGV, info)
    {
        Early::Moved
    } else {
        leaves_no_core(cx, me, Signal::SIGSEGV);
        Early::Dying
    }
}

/// Why a frame doesn't come back.
enum NoReturn {
    Killed,
    NoMemory,
    /// SIGSEGV, with this address.
    Fault(Word),
}
impl From<AccessError> for NoReturn {
    fn from(why: AccessError) -> NoReturn {
        match why {
            AccessError::Killed(_) => NoReturn::Killed,
            AccessError::NoMemory => NoReturn::NoMemory,
            AccessError::Fault { .. } => NoReturn::Fault(Word::ZERO),
        }
    }
}

/// Copies each region of the frame into `room` once, and validates every field. Nothing has changed yet when it's back.
fn read_frame<S: Sys>(
    cx: &mut Cx<'_, S>,
    room: &mut FrameRoom<S>,
) -> Result<RestoreVectors, NoReturn>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    const FAULT: NoReturn = NoReturn::Fault(Word::ZERO);
    let primary = cx.regs().sigreturn_context().ok_or(FAULT)?;
    let mut can_load = None;
    cx.extra(|extra| can_load = Some(<S::A as Arch>::Regs::can_load(extra)));
    let can_load = must(can_load, "whoever asks for the state has it");

    // Single-copy + validate loop (1 stage on arm64; up to 3 non-overlapping stages on x86-64).
    let mut stage = SigreturnStage::Context;
    let mut read_at = primary.at;
    let primary_slice = FrameSlice {
        offset: 0,
        len: primary.len,
    };
    let mut read_into = primary_slice;
    let restore_vectors = loop {
        room.read_from((&cx.space, &mut cx.at, &cx.me), read_at, read_into)?;
        let step = <S::A as Arch>::Regs::sigreturn_validate(stage, room.view(), can_load);
        match step.map_err(|SigreturnFailed { addr }| NoReturn::Fault(addr))? {
            SigreturnStep::Ready(vectors) => break vectors,
            SigreturnStep::ReadMore { at, into } => {
                stage = stage.next().ok_or(FAULT)?;
                (read_at, read_into) = (at, into);
            }
        }
    };

    // Planted mistake: re-read the primary ucontext AFTER validating it, opening a TOCTOU window
    // if another process shares the stack page.
    if wrong!(TheFrameIsReadTwice) {
        cx.give_way();
        let again = room.read_from((&cx.space, &mut cx.at, &cx.me), primary.at, primary_slice);
        if again.is_err() {}
    }
    Ok(restore_vectors)
}

/// `rt_sigreturn(2)`. Copies each region of the signal frame into the thread's kernel buffer ONCE,
/// validates every field before changing any state, and only then restores registers, vector state,
/// alternate stack, and signal mask. Always returns `Early::Moved` or `Early::Dying`.
pub(crate) fn rt_sigreturn<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Early
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    let mut room = match take_room(cx, me) {
        Ok(room) => room,
        Err(why) => {
            has_no_room(cx, me, why);
            return Early::Dying;
        }
    };
    let old_sp = cx.regs().sp();
    let ready = read_frame(cx, &mut room).map(|restore_vectors| {
        // All checks passed: infallibly commit registers, vector state, alternate stack, and mask.
        let ready = cx.regs().sigreturn_apply_regs(room.view());
        cx.extra(|extra| {
            <S::A as Arch>::Regs::sigreturn_apply_extra(extra, room.view(), restore_vectors);
        });
        ready
    });
    me.signal.put_room(&mut cx.at, room);
    let ready = match ready {
        Ok(ready) => ready,
        Err(NoReturn::Killed) => return Early::Dying,
        Err(NoReturn::NoMemory) => {
            end_with_sigsegv(cx, me);
            return Early::Dying;
        }
        Err(NoReturn::Fault(addr)) => return sigreturn_fault(cx, me, addr),
    };

    let check_sp = match (
        CpuOf::<S>::ALTSTACK_ON_SIGRETURN,
        wrong!(AnotherStackPointerDecides),
    ) {
        (AltstackRestoreCheck::BeforeRestore, false)
        | (AltstackRestoreCheck::AfterRestore, true) => old_sp,
        (AltstackRestoreCheck::AfterRestore, false)
        | (AltstackRestoreCheck::BeforeRestore, true) => ready.restored_sp,
    };
    if !wrong!(TheOtherStackDoesntComeBack) {
        me.signal
            .restore_stack::<CpuOf<S>>(&mut cx.at, check_sp, ready.stack);
    }
    let thread = cx.thread();
    me.signals().restore_mask(&mut cx.at, ready.mask, thread);
    Early::Moved
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use carrick_ladder::{
        alone::alone,
        fake_cpu::{Fake, Setup},
        one_each::own_errands,
    };
    use carrick_linux_abi::{
        ChosenStack, LastFault, Pid, SigInfo, SigStack, SignalSet, Uid,
        frame::aarch64::{FRAME_LEN, FrameData, RegsImage, UCONTEXT_LEN, frame_below, write_frame},
    };
    use carrick_mem::Counted;
    use core::{array, iter};
    use std::vec::Vec;

    /// All frames but so many, and no two of those that are left are side by side.
    fn all_but(at: &mut At<'_, Top>, mut left: usize) -> Vec<Counted<Fake>> {
        let one = || Fake::memory().frames.take(at).ok();
        let mut all: Vec<_> = iter::from_fn(one).collect();
        all.retain(|frame| {
            let stays = left == 0 || !frame.frame().0.is_multiple_of(2);
            left -= usize::from(!stays);
            stays
        });
        own_errands(&mut at.lend());
        assert_eq!(left, 0, "there are more frames than that");
        all
    }
    fn no_two_are_side_by_side(at: &mut At<'_, Top>) -> bool {
        Array::<u8, Fake>::new().reserve(at, PAGE + 1).is_err()
    }
    /// arm64's frame is longer than a page. There is room for it, though no two free frames are side by side. The program gets all of it
    /// in one piece, and all of a context comes back.
    #[test]
    fn a_long_frame_lies_in_two_pages() {
        const RAM: u64 = 8 << 20;
        const PAGES: usize = 3;
        /// A frame's two pieces, the program's pages, and some for the tables.
        const FREE: usize = 16;
        let test = |at: &mut At<'_, Top>, me: &Current<'_, Fake>, space: &Space<Fake>, start| {
            let others = all_but(at, FREE);
            assert!(no_two_are_side_by_side(at));
            let room = FrameRoom::<Fake>::new(at, FRAME_LEN).ok();
            let mut room = room.expect("room for a frame, and no two free frames are side by side");

            let general = array::from_fn(|n| RegVal::new(0x1111 * (n as u64 + 1)));
            let [sp, pc, pstate, fpcr, fpsr] = [0x7000, 0x8000, 0, 0x100, 0x200].map(RegVal::new);
            let frame = FrameData {
                regs: &RegsImage {
                    general,
                    sp,
                    pc,
                    pstate,
                },
                stack: SigStack::NONE,
                mask: SignalSet::from(Signal::SIGUSR2),
                info: &SigInfo::sent(Signal::SIGUSR1, SigCode::USER, Some(Pid::FIRST), Uid(0)),
                vectors: &array::from_fn(|n| (n as u128 + 1) << 64 | 0x77),
                fpcr,
                fpsr,
                fault: LastFault::NONE,
            };
            let mut whole = [0; FRAME_LEN];
            assert!(
                write_frame(FrameBuf::new(&mut whole), &frame),
                "a frame in one piece"
            );
            assert!(write_frame(room.buf(), &frame), "a frame in two pieces");
            // The program's pages end elsewhere than ours do.
            let top: UserVa = start;
            let top = Word::from(top.get() + (PAGES * PAGE) as u64 - 0x500);
            let chosen = ChosenStack {
                top,
                switched_to_alt: false,
                alt_base: None,
            };
            let places = frame_below(chosen).expect("room on its stack");
            let all = FrameSlice {
                offset: 0,
                len: places.len,
            };
            let written = room.write_to((space, at, me), places.bottom, all);
            written.expect("its stack is there");
            let theirs = |all| Transfer::new(space, frame_range(places.bottom, all));
            let mut came = [0; FRAME_LEN];
            theirs(all)
                .get(at, me, &Racy::of(&mut came))
                .expect("its frame");
            assert!(came == whole, "the program has another frame");

            let mut any: Vec<_> = (0..UCONTEXT_LEN).map(|n| (n % 251) as u8).collect();
            let context = FrameSlice {
                offset: 0,
                len: UCONTEXT_LEN,
            };
            theirs(context)
                .put(at, me, &Racy::of(&mut any))
                .expect("its stack");
            let read = room.read_from((space, at, me), places.bottom, context);
            read.expect("its context");
            let had = [&room.first[..], &room.rest[..]].concat();
            assert!(had[..UCONTEXT_LEN] == any, "another context comes back");
            assert!(no_two_are_side_by_side(at));
            drop((room, others))
        };
        alone(
            "signal::deliver::tests::a_long_frame_lies_in_two_pages",
            || {
                let setup = Setup {
                    cpus: 1,
                    ram: RAM,
                    drain: own_errands,
                };
                Fake::run(setup, |_, at, me| {
                    Fake::with_pages(at, me, PAGES, |at, space, start| test(at, me, space, start))
                });
            },
        )
    }
}

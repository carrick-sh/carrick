//! Whole programs on the fake CPU, for what depends on the host's taking nothing for a while, or on what it hears first. Each
//! call's other answers are compared with real Linux: `descriptors` and `tests/linux.rs` in `carrick-ladder`.
extern crate std;

use crate::{
    Arg, Base, Begins, FrameInputs, Linux, LinuxRegs, Mistake, RestoreVectors, SigreturnFailed,
    SigreturnRead, SigreturnReady, SigreturnStage, SigreturnStep, StoppedInACall,
};
use carrick_arch::{Arch, UserVa};
use carrick_elf::*;
use carrick_kernel::*;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, FakeExtra, FakeRegs, Host, Step},
    hosted::{
        File, LinuxLaunch, ROOM, Slow, boot_with, code, launch_linux, launch_linux_in, linux_files,
        only_one_is_at, refused, stop,
    },
};
use carrick_linux::Packer;
use carrick_linux_abi::{
    Answer, Call, ChildStack, ChosenStack, CpuCan, Errno, Feature, Features, FrameBuf, FramePlaces,
    FrameView, Iovec, LINUX, LastFault, RegVal, SegmentBase, ThreadName, Word, X86_64, frame,
    x86_64::*,
};
use carrick_mem::{Ref, Sys};
use carrick_sync::{At, Top};
use carrick_wire::{
    Count, End, Event, HostError, How, News, PersonalityName, Request, StartError, Writer,
    bytes_of, low_half,
    x86::{MxcsrBits, XSave},
};
use core::{
    ffi::CStr,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};
use std::{string::String, sync::Mutex, vec, vec::Vec};

/// Every answer, in order. Each test has a process of its own, and its programs run one after the other.
pub(crate) static ANSWERS: Mutex<Vec<i64>> = Mutex::new(Vec::new());

/// A step has room for two numbers, and a call has up to six arguments. So each number is two of them. The upper half of the
/// call's own number, where Linux doesn't look, has what is left, and what that is goes by the call:
///
/// | | |
/// |---|---|
/// | `statx` | the fifth argument. In `ppoll` that's how long a set of signals is, and in all other calls it's 0 |
/// | `fadvise64` | [`WHOLE`] if the second number is one argument |
/// | the others | what the first two arguments have above their lower half: see [`far`] |
///
/// Only `mmap` has six: see [`maps`].
impl LinuxRegs for FakeRegs {
    type Cpu = X86_64;
    type Extra = FakeExtra;
    type CanLoad = MxcsrBits;
    const MACHINE: Machine = Machine::X86_64;
    const PLATFORM: &'static CStr = c"fake";
    const STOPPED_IN_A_CALL: StoppedInACall = StoppedInACall::ShowsTheCall;
    fn can() -> CpuCan {
        CpuCan {
            first: None,
            second: None,
        }
    }
    fn call(&self) -> (Call, [Arg; 6]) {
        let [n, one, two] = self.call;
        let half = |n: u64| n & 0xffff_ffff;
        let above = |shift: u32| (n >> shift & 0x7fff) << 32;
        let mut args = match low_half(n) {
            SYS_STATX | SYS_GETSOCKOPT | SYS_SETSOCKOPT | 25 => {
                [half(one), one >> 32, half(two), two >> 32, n >> 32, 0]
            }
            SYS_FADVISE64 if n >> 32 == WHOLE => [half(one), 0, two, one >> 32, 0, 0],
            _ => {
                let (first, second) = (above(32) | half(one), above(47) | one >> 32);
                let fifth = if low_half(n) == SYS_PPOLL { 8 } else { 0 };
                [first, second, half(two), two >> 32, fifth, 0]
            }
        };
        if low_half(n) == SYS_MMAP {
            let pages = i64::from((two >> 16) as i16);
            args[4] = two >> 8 & 0xff;
            args[5] = (pages * PAGE as i64).cast_unsigned()
        }
        carrick_linux_abi::x86_64::call(half(n), args.map(Arg::new))
    }
    fn number(&self) -> u32 {
        let [n, ..] = self.call;
        low_half(n)
    }
    fn feature(&self) -> Option<Feature> {
        let [n, ..] = self.call;
        carrick_linux_abi::x86_64::feature(n & 0xffff_ffff)
    }
    fn answer(&mut self, a: Answer) {
        self.call[0] = a.register();
        ANSWERS.lock().unwrap().push(a.register().cast_signed())
    }
    fn again(&mut self) {
        self.pc = self.pc.wrapping_sub(Step::LEN)
    }
    fn moves_to(&mut self, stack: ChildStack) {
        if let Some(top) = stack.top() {
            self.sp = top
        }
    }
    /// It has no segments.
    fn base(_: &mut FakeExtra, _: SegmentBase) -> Option<Base<'_>> {
        None
    }
    fn thread_pointer(extra: &mut FakeExtra, to: Arg) -> Result<(), Errno> {
        extra.0 = to.address().ok_or(Errno::EPERM)?.get();
        Ok(())
    }
    fn sp(&self) -> Word {
        Word::from(self.sp)
    }
    fn goes_on_at(&mut self, at: UserVa) {
        self.pc = at.get()
    }
    fn mistake(&self, trouble: Trouble, _: &FakeExtra, before: LastFault) -> Mistake {
        let on_x86 = carrick_cpu_x86::Regs {
            rip: self.pc,
            ..Default::default()
        };
        on_x86.mistake(trouble, &Default::default(), before)
    }
    fn frame_below(chosen: ChosenStack) -> Option<FramePlaces> {
        frame::x86_64::frame_below(chosen)
    }
    fn write_frame(&self, extra: &FakeExtra, inputs: &FrameInputs<'_>, into: FrameBuf<'_>) -> bool {
        let mut xsave = XSave {
            xstate_bv: 7,
            ..XSave::default()
        };
        xsave.xmm[0][0] = extra.0;
        let regs = frame::x86_64::RegsImage {
            r8: RegVal::ZERO,
            r9: RegVal::ZERO,
            r10: RegVal::ZERO,
            r11: RegVal::ZERO,
            r12: RegVal::new(self.turns),
            r13: RegVal::ZERO,
            r14: RegVal::ZERO,
            r15: RegVal::ZERO,
            rdi: RegVal::new(self.call[1]),
            rsi: RegVal::new(self.call[2]),
            rbp: RegVal::ZERO,
            rbx: RegVal::ZERO,
            rdx: RegVal::ZERO,
            rax: RegVal::new(self.call[0]),
            rcx: RegVal::ZERO,
            rsp: RegVal::new(self.sp),
            rip: RegVal::new(self.pc),
            eflags: RegVal::ZERO,
        };
        frame::x86_64::write_frame(
            into,
            &frame::x86_64::FrameData {
                places: inputs.places,
                restorer: inputs.restorer,
                regs: &regs,
                stack: inputs.stack,
                mask: inputs.mask,
                info: inputs.info,
                fault: inputs.fault,
                vectors: &xsave,
            },
        )
    }
    fn begin_handler(&mut self, how: &Begins) {
        self.pc = how.handler.get();
        self.sp = how.places.context.get();
        self.call = [
            u64::from(how.signal.get()),
            how.places.info.get(),
            how.places.context.get(),
        ];
        self.turns = 0;
    }
    fn reset_handler_extra(extra: &mut FakeExtra) {
        extra.0 = 0;
    }
    fn sigreturn_context(&self) -> Option<SigreturnRead> {
        let at = UserVa::new(self.sp)?;
        let last = self
            .sp
            .checked_add((frame::x86_64::UCONTEXT_LEN - 1) as u64)?;
        UserVa::new(last)?;
        Some(SigreturnRead {
            at,
            len: frame::x86_64::UCONTEXT_LEN,
        })
    }
    /// The bits that every CPU has.
    fn can_load(_: &FakeExtra) -> MxcsrBits {
        MxcsrBits::of(&XSave {
            mxcsr_mask: 0xffff,
            ..XSave::default()
        })
    }
    fn sigreturn_validate(
        stage: SigreturnStage,
        room: FrameView<'_>,
        bits: MxcsrBits,
    ) -> Result<SigreturnStep, SigreturnFailed> {
        <carrick_cpu_x86::Regs as LinuxRegs>::sigreturn_validate(stage, room, bits)
    }
    fn sigreturn_apply_regs(&mut self, room: FrameView<'_>) -> SigreturnReady {
        let uc = carrick_wire::must(frame::x86_64::read_ucontext(room), "validated ucontext");
        self.pc = uc.regs.rip.get();
        self.sp = uc.regs.rsp.get();
        self.call = [uc.regs.rax.get(), uc.regs.rdi.get(), uc.regs.rsi.get()];
        self.turns = uc.regs.r12.get();
        SigreturnReady {
            mask: uc.mask,
            stack: uc.stack,
            restored_sp: uc.regs.rsp.word(),
        }
    }
    fn sigreturn_apply_extra(extra: &mut FakeExtra, room: FrameView<'_>, mode: RestoreVectors) {
        let (fp_mode, slice_len) = match mode {
            RestoreVectors::Reset => (frame::x86_64::FpstateMode::Reset, 0),
            RestoreVectors::Legacy => (
                frame::x86_64::FpstateMode::LegacyOnly,
                frame::x86_64::FXSAVE_LEN,
            ),
            RestoreVectors::Extended => (
                frame::x86_64::FpstateMode::Extended,
                frame::x86_64::FPSTATE_LEN,
            ),
            RestoreVectors::Arm64(_) => return,
        };
        let mut xsave = XSave::default();
        let view = room
            .slice(frame::x86_64::UCONTEXT_LEN, slice_len)
            .unwrap_or(room);
        frame::x86_64::apply_fpstate(fp_mode, view, &mut xsave);
        extra.0 = xsave.xmm[0][0];
    }
}
const WHOLE: u64 = 1;
/// posix_fadvise(2) from the start on, also about a length that has no 32 bits, or is less than 0.
pub(crate) fn advise(fd: u32, len: i64, advice: u32) -> Step {
    let fd_and_advice = u64::from(fd) | u64::from(advice) << 32;
    let n = u64::from(SYS_FADVISE64) | WHOLE << 32;
    Step::Call([n, fd_and_advice, len.cast_unsigned()])
}
pub(crate) fn call<const N: usize>(n: u32, args: [u32; N]) -> Step {
    let arg = |which: usize| args.get(which).copied().map_or(0, u64::from);
    let two = |low: usize| arg(low) | arg(low + 1) << 32;
    let has_a_fifth = [SYS_STATX, SYS_GETSOCKOPT, SYS_SETSOCKOPT].contains(&n);
    assert!(N < 5 || has_a_fifth, "only these have a fifth here");
    Step::Call([u64::from(n) | arg(4) << 32, two(0), two(2)])
}
/// `mmap` of a file, from this page of it on. Linux doesn't look at the upper bits of the rights, so they have the last two.
pub(crate) fn maps(at: u32, len: u32, rights: u32, flags: u32, fd: u32, from: i16) -> Step {
    let from = u32::from(from.cast_unsigned());
    call(SYS_MMAP, [at, len, rights | fd << 8 | from << 16, flags])
}
/// The same as [`call`] with two numbers of up to 47 bits. All addresses are such.
pub(crate) fn far(n: u32, one: u64, two: u64, args: [u32; 2]) -> Step {
    let Step::Call([number, first, second]) = call(n, [one as u32, two as u32, args[0], args[1]])
    else {
        unreachable!("a call is one")
    };
    Step::Call([number | one >> 32 << 32 | two >> 32 << 47, first, second])
}

/// Installs a handler for `signal` that stores `1` at `handled_at` and returns through `rt_sigreturn`.
/// Wraps `body` by placing the 2-step handler behind an explicit `exit_group(0)` at the end.
pub(crate) fn with_handler(
    signal: u32,
    action_at: u32,
    handled_at: u32,
    body: &[Step],
) -> Vec<Step> {
    const SA_RESTORER: u64 = 0x0400_0000;
    let setup_len = 6usize;
    let handler_idx = setup_len + body.len() + 1;
    let entry = u64::from(CODE) + handler_idx as u64 * Step::LEN;
    let setup = [
        Step::Store(handled_at.into(), 0),
        Step::Store(action_at.into(), entry),
        Step::Store((action_at + 8).into(), SA_RESTORER),
        Step::Store((action_at + 16).into(), entry),
        Step::Store((action_at + 24).into(), 0),
        call(SYS_RT_SIGACTION, [signal, action_at, 0, 8]),
    ];
    let handler = [
        Step::Store(handled_at.into(), 1),
        call(SYS_RT_SIGRETURN, []),
    ];
    [&setup[..], body, &[call(SYS_EXIT_GROUP, [0])], &handler[..]].concat()
}

/// fork(2), and then the parent does something else than the child, which ends after that.
pub(crate) fn forks(child: &[Step], parent: &[Step]) -> Vec<Step> {
    // It goes back so many steps from the second one, unless the answer is 0. That is past the child's.
    let over = child.len() as u64 + 2;
    let to_the_parents = Step::Until {
        back: over.wrapping_neg(),
        n: 0,
    };
    let fork = [call(SYS_FORK, []), to_the_parents];
    [&fork, child, &[call(SYS_EXIT_GROUP, [0])], parent].concat()
}
/// What a program has at [`DATA`]: texts, each with a zero behind it.
#[derive(Default)]
pub(crate) struct Texts(pub(crate) Vec<u8>);
impl Texts {
    /// Where that one is.
    pub(crate) fn at(&mut self, text: &str) -> u32 {
        let at = DATA + self.0.len() as u32;
        self.0.extend(text.bytes());
        self.0.push(0);
        at
    }
}

pub(crate) const CODE: u32 = 0x40_0000;
/// The program can write here.
pub(crate) const DATA: u32 = 0x50_0000;
pub(crate) const PAGE: usize = 4096;
/// A launch of one program: these steps, with a page of data.
pub(crate) fn program(steps: &[Step], data: &[u8]) -> LinuxLaunch {
    program_with(Features::default(), steps, data)
}
fn program_with(features: Features, steps: &[Step], data: &[u8]) -> LinuxLaunch {
    linux_files(features, &[File::unnamed(&file(steps, data))])
}
/// A file with these steps, and with this data and zeros up to a page's end, or with one page of them. Then it ends with 0.
pub(crate) fn file(steps: &[Step], data: &[u8]) -> Vec<u8> {
    file_with(steps, data, data.len().next_multiple_of(PAGE).max(PAGE))
}
/// The same with more zeros behind the data, so many bytes in all. Nobody has touched the pages that have only zeros.
pub(crate) fn file_with(steps: &[Step], data: &[u8], in_memory: usize) -> Vec<u8> {
    let code = code(&[steps, &[call(SYS_EXIT_GROUP, [0])]].concat());
    assert!(code.len() <= PAGE && data.len() <= in_memory);
    let segments = [
        segment(CODE, 5, PAGE, code.len(), PAGE),
        segment(DATA, 6, 2 * PAGE, data.len(), in_memory),
    ];
    let mut pages = code;
    pages.resize(PAGE, 0);
    pages.extend(data);
    pages.resize(pages.len().next_multiple_of(PAGE), 0);
    file_of(&segments, &pages)
}
/// A part of a program: where it goes, what may be done there, where in the file it is, and how long it is there and in memory.
pub(crate) fn segment(at: u32, flags: u32, offset: usize, len: usize, in_memory: usize) -> Segment {
    Segment {
        kind: SegmentKind::LOAD,
        flags: SegmentFlags(flags),
        offset: FileOffset(offset as u64),
        address: Address(at.into()),
        physical: Address(at.into()),
        file_len: len as u64,
        memory_len: in_memory as u64,
        align: PAGE as u64,
    }
}
/// A file with these parts, which begins at [`CODE`]. Its head is a page, and then come these.
pub(crate) fn file_of(segments: &[Segment], pages: &[u8]) -> Vec<u8> {
    file_as(FileKind::FIXED, CODE, segments, pages)
}
/// The same for one that begins somewhere else, or that can go anywhere.
pub(crate) fn file_as(kind: FileKind, entry: u32, segments: &[Segment], pages: &[u8]) -> Vec<u8> {
    let header = FileHeader {
        ident: Ident::ELF64,
        kind,
        machine: Machine::X86_64,
        version: 1,
        entry: Address(entry.into()),
        segments: FileOffset(size_of::<FileHeader>() as u64),
        sections: FileOffset(0),
        flags: 0,
        own_len: size_of::<FileHeader>() as u16,
        segment_len: size_of::<Segment>() as u16,
        segment_count: segments.len() as u16,
        section_len: 0,
        section_count: 0,
        section_names: 0,
    };
    let mut file = vec![0; PAGE];
    let mut to = Writer::new(&mut file);
    to.put(&header).unwrap();
    segments.iter().for_each(|one| to.put(one).unwrap());
    file.extend(pages);
    file
}
fn boot() -> Host {
    boot_on(2)
}
pub(crate) fn boot_on(cpus: u32) -> Host {
    // Miri takes long to go through it all.
    const RAM: u64 = if cfg!(miri) { 14 << 20 } else { 64 << 20 };
    boot_on_with(cpus, RAM)
}
/// The same with so many bytes of memory.
pub(crate) fn boot_on_with(cpus: u32, ram: u64) -> Host {
    boot_with(cpus, ram, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            let (linux, last) = (Linux::new(kinds, at)?, Mutex::new(None));
            kinds.add(at, Watched { linux, last })
        })
    })
}
/// Whether somebody keeps each process until the next one begins.
static KEEPS: AtomicBool = AtomicBool::new(false);
/// Linux, and somebody who may still have the process that began last. A parent that hasn't waited for its child has it
/// too.
struct Watched<S: Sys> {
    linux: Linux<S>,
    last: Mutex<Option<Ref<dyn ProcessRole<S>>>>,
}
impl<S: Sys> Named for Watched<S> {
    const NAME: PersonalityName = LINUX;
}
impl<S: Sys> Personality<S> for Watched<S>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let roles = self.linux.admit(at, what)?;
        let kept = KEEPS.load(Relaxed).then(|| roles.process.clone());
        *self.last.lock().unwrap() = kept;
        Ok(roles)
    }
    fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        self.linux.audit(idle)
    }
}
pub(crate) const ENDED: News = News::Ended(End {
    how: How::Exited,
    code: 0,
});
pub(crate) fn no(why: Errno) -> i64 {
    Answer::from(why).register().cast_signed()
}
/// Its standard output is a stream. The host takes nothing before the kernel sleeps, and then as much as there is.
/// Returns what came out, and all answers.
pub(crate) fn runs(host: &mut Host, job: u32, what: &LinuxLaunch) -> (Vec<u8>, Vec<i64>) {
    runs_in(host, Packer::new(), job, what)
}
/// The same with an image that has this too.
pub(crate) fn runs_in(
    host: &mut Host,
    image: Packer<'_>,
    job: u32,
    what: &LinuxLaunch,
) -> (Vec<u8>, Vec<i64>) {
    answers_of(host, job, |host| {
        launch_linux_in(host, image, job, [0, 1, 0], what)
    })
}
/// The same for whatever starts this job, with its output as the first offer.
pub(crate) fn answers_of(
    host: &mut Host,
    job: u32,
    starts: impl FnOnce(&mut Host),
) -> (Vec<u8>, Vec<i64>) {
    let (said, answers, end) = ends_with(host, job, starts);
    assert_eq!(end, ENDED);
    (said, answers)
}
/// The same for one that may end in any way. The last is how.
pub(crate) fn ends_with(
    host: &mut Host,
    job: u32,
    starts: impl FnOnce(&mut Host),
) -> (Vec<u8>, Vec<i64>, News) {
    ends(host, job, starts).unwrap_or_else(|answers| panic!("it waits, after {answers:?}"))
}
/// The same for one that may wait for ever. The error is what it has been told until then.
pub(crate) fn ends(
    host: &mut Host,
    job: u32,
    starts: impl FnOnce(&mut Host),
) -> Result<(Vec<u8>, Vec<i64>, News), Vec<i64>> {
    let mut slow = Slow::new(ROOM);
    starts(host);
    // The host hasn't opened it yet, so it gets no bytes.
    let open = slow.keep_the_open(host);
    slow.serve(host, |_, _| ());
    slow.take(host, open);
    slow.serve(host, |_, _| ());
    let answers = core::mem::take(&mut *ANSWERS.lock().unwrap());
    if slow.closed.is_empty() {
        return Err(answers);
    }
    let Some((its, end)) = slow.news.pop() else {
        panic!("nobody has said how it ended")
    };
    assert_eq!(its, job, "who has ended");
    Ok((slow.closed.remove(0), answers, end))
}

pub(crate) const F_SETFL: u32 = 4;
const O_NONBLOCK: u32 = 0o4000;

/// 16 pages fill the stream but for what the first write leaves free. Nobody takes anything meanwhile, so a write that
/// waits would wait for ever.
#[test]
fn a_nonblocking_write_doesnt_wait() {
    alone("calls::a_nonblocking_write_doesnt_wait", || {
        let mut host = boot();
        let page = PAGE as u32;
        let write = |len| call(SYS_WRITE, [1, DATA, len]);
        // Two pieces of 100 bytes, and between them one without any.
        let piece = |base: u32, len: u64| Iovec {
            base: Word::from(u64::from(base)),
            len: Word::from(len),
        };
        let pieces = [piece(DATA + 100, 100), piece(0, 0), piece(DATA + 300, 100)];
        let mut data = bytes_of(&pieces).to_vec();
        data.resize(PAGE, 0);
        for (n, byte) in data.iter_mut().enumerate().skip(48) {
            *byte = (n / 100) as u8
        }
        let writev = call(SYS_WRITEV, [1, DATA, 3]);
        let steps = [
            call(SYS_FCNTL, [1, F_SETFL, O_NONBLOCK]),
            write(page),
            Step::Repeat { back: 1, times: 14 },
            write(page - 150),
            // Either of its pieces would fit alone, but both are one write.
            writev,
            write(151),
            write(150),
            write(1),
            write(0),
            call(SYS_WRITE, [1, 8, 1]),
        ];
        let (out, answers) = runs(&mut host, 1, &program(&steps, &data));
        let again = no(Errno::EAGAIN);
        let (all, few) = (i64::from(page), i64::from(page) - 150);
        let mut want = vec![0];
        want.extend([all; 15]);
        want.extend([few, again, again, 150, again, 0, again]);
        assert_eq!(answers, want, "with a full stream");
        assert_eq!(out.len(), ROOM);

        // Two pages, and room for one. That one goes, and the program hears so. Otherwise it would write it again.
        let two = [piece(DATA, 4096), piece(DATA, 4096)];
        let two_pages = call(SYS_WRITEV, [1, DATA, 2]);
        let steps = [
            call(SYS_FCNTL, [1, F_SETFL, O_NONBLOCK]),
            write(page),
            Step::Repeat { back: 1, times: 14 },
            two_pages,
            two_pages,
        ];
        let (out, answers) = runs(&mut host, 3, &program(&steps, bytes_of(&two)));
        assert_eq!(answers[16..], [all, again], "with room for a page");
        assert_eq!(out.len(), ROOM);

        // With room for all of it.
        let steps = [writev, call(SYS_FCNTL, [1, F_SETFL, O_NONBLOCK]), writev];
        let (out, answers) = runs(&mut host, 2, &program(&steps, &data));
        assert_eq!(answers, [200, 0, 200]);
        let one = [&data[100..200], &data[300..400]].concat();
        assert_eq!(out, one.repeat(2), "one piece behind the other");
        stop(host)
    })
}

/// There's nothing before the page of data, and nothing behind it. The first piece that is wrong counts. Linux 7.0 (x86-64)
/// said all of these, for a pipe, a file and the null device.
#[test]
fn a_list_that_runs_into_a_hole() {
    alone("calls::a_list_that_runs_into_a_hole", || {
        const LEN: u32 = 8;
        const PIECE: u32 = 16;
        const END: u32 = DATA + PAGE as u32;
        const KERNELS: u64 = 1 << 63;
        let negative = 1u64 << 63;
        let (good, bad) = ([u64::from(DATA), 1], [u64::from(DATA), negative]);
        let (fault, invalid) = (Errno::EFAULT, Errno::EINVAL);
        let bytes = |words: &[u64]| -> Vec<u8> {
            let each = words.iter().flat_map(|word| bytes_of(word).to_vec());
            each.collect()
        };
        // Where the list is, how many pieces it has, and what is there at the page's start or at its end.
        let at_the_end = |pieces: &[[u64; 2]]| {
            let words = pieces.concat();
            let len = size_of_val(&words[..]);
            let mut data = vec![0; PAGE];
            data[PAGE - len..].copy_from_slice(&bytes(&words));
            (END - len as u32, data)
        };
        let at_the_start = |before: u32, words: &[u64]| (DATA - before, bytes(words));
        // Behind these comes one more, with its address on the page and its length in the hole.
        let torn = |pieces: &[[u64; 2]]| {
            let (at, mut data) = at_the_end(pieces);
            data.drain(..LEN as usize);
            data.extend([0; LEN as usize]);
            (at - LEN, data)
        };
        let mut host = boot();
        for (job, ((at, data), count, want)) in (1..).zip([
            (at_the_end(&[good]), 2, fault),
            (at_the_end(&[bad]), 2, invalid),
            (at_the_end(&[good, bad]), 3, invalid),
            (at_the_end(&[[KERNELS, 1]]), 2, fault),
            (at_the_end(&[[KERNELS, 1], bad]), 3, invalid),
            (torn(&[bad]), 2, invalid),
            (torn(&[good]), 2, fault),
            // An address is missing, so nobody looks at the length beside it, or at any behind that.
            (at_the_start(LEN, &[negative]), 1, fault),
            (at_the_start(LEN, &[1]), 1, fault),
            (at_the_start(LEN, &[1, bad[0], bad[1]]), 2, fault),
            // Here a length is missing.
            (at_the_start(PIECE, &bad), 2, fault),
        ]) {
            let steps = [call(SYS_WRITEV, [1, at, count])];
            let (out, answers) = runs(&mut host, job, &program(&steps, &data));
            assert_eq!(answers, [no(want)], "case {job} of a list with a hole");
            assert!(out.is_empty());
        }
        stop(host)
    })
}

/// Nobody will ever take what is in the stream, so there is no sense in trying it again.
#[test]
fn a_full_output_that_nobody_reads() {
    alone("calls::a_full_output_that_nobody_reads", || {
        let mut host = boot();
        let page = PAGE as u32;
        // Descriptor 1, and it asks for nothing. What is wrong with it comes all the same.
        let data = [1u64];
        let full = [
            call(SYS_FCNTL, [1, F_SETFL, O_NONBLOCK]),
            call(SYS_WRITE, [1, DATA, page]),
            Step::Repeat { back: 1, times: 15 },
            call(SYS_WRITE, [1, DATA, 1]),
        ];
        let broken = [
            call(SYS_POLL, [DATA, 1, 0]),
            Step::Until { back: 1, n: 1 },
            call(SYS_WRITE, [1, DATA, 1]),
        ];
        let steps = [&full[..], &broken].concat();
        let mut slow = Slow::new(ROOM);
        let payload = program(&steps, bytes_of(&data));
        launch_linux(&mut host, 1, [0, 1, 0], &payload);
        let open = slow.keep_the_open(&mut host);
        let again = no(Errno::EAGAIN);
        while !ANSWERS.lock().unwrap().contains(&again) {
            std::thread::yield_now()
        }
        host.answer(open, refused(HostError::Closed));
        slow.serve(&mut host, |_, _| ());
        let answers = core::mem::take(&mut *ANSWERS.lock().unwrap());
        assert_eq!(answers[17], again, "a full one");
        let last = [1, no(Errno::EPIPE)];
        assert!(answers.ends_with(&last), "nobody reads: {answers:?}");
        stop(host)
    })
}

/// The host hears that an output is closed as soon as nobody has it any more: when the program closes it, or else when the
/// program ends, and before it hears of that. Its parent may not have waited for it yet: see `Watched`.
#[test]
fn an_output_closes_with_its_last_descriptor() {
    alone("calls::an_output_closes_with_its_last_descriptor", || {
        let mut host = boot();
        KEEPS.store(true, Relaxed);
        let closes = |n| call(SYS_CLOSE, [n]);
        let dup = call(SYS_DUP, [1]);
        let write = |to| call(SYS_WRITE, [to, DATA, 1]);
        for (job, steps, want) in [
            (1, vec![write(1)], vec![1]),
            (2, vec![closes(1), write(1)], vec![0, no(Errno::EBADF)]),
            (3, vec![dup, closes(1), write(3)], vec![3, 0, 1]),
        ] {
            let mut slow = Slow::new(ROOM);
            launch_linux(&mut host, job, [0, 1, 0], &program(&steps, b"x"));
            let mut heard = Vec::new();
            slow.serve(&mut host, |_, request| {
                if let Request::Close { .. } = request {
                    heard.push("closed")
                } else if let Request::Report { news: ENDED, .. } = request {
                    heard.push("ended")
                }
            });
            assert_eq!(heard, ["closed", "ended"], "what the host hears");
            let written = usize::from(want.ends_with(&[1]));
            assert_eq!(slow.closed, [vec![b'x'; written]]);
            let answers = core::mem::take(&mut *ANSWERS.lock().unwrap());
            assert_eq!(answers, want);
        }
        // The next one lets go of the last one.
        KEEPS.store(false, Relaxed);
        runs(&mut host, 4, &program(&[], &[]));
        stop(host)
    })
}

/// There's one CPU, and its next program computes for ever.
#[test]
fn a_closed_output_is_heard_beside_a_busy_program() {
    alone(
        "calls::a_closed_output_is_heard_beside_a_busy_program",
        || an_output_closes_and_nothing_follows(true),
    )
}
/// Or it has nothing else to do.
#[test]
fn a_closed_output_is_heard_before_the_cpu_sleeps() {
    alone(
        "calls::a_closed_output_is_heard_before_the_cpu_sleeps",
        || an_output_closes_and_nothing_follows(false),
    )
}
/// The host hasn't answered an earlier report, so the program's end can't be told yet. What closes its output has to ring
/// for that alone, as it must if the program's container goes on.
fn an_output_closes_and_nothing_follows(beside_a_busy_program: bool) {
    let mut host = boot_on(1);
    // Protect against short-slices.sh / CARRICK_FAKE_CLOCK=run interrupting between steps.
    host.stop_the_clock();
    let here = u64::from(DATA);
    let there = here + 1024;
    let close_none = call(SYS_CLOSE, [9]);
    host.hold(here);
    let first = program(&[Step::Load(here), close_none], &[]);
    launch_linux(&mut host, 1, [0, 1, 0], &first);
    let mut slow = Slow::new(ROOM);
    let open = slow.keep_the_open(&mut host);
    let loaded = slow.keep(&mut host, |_, asked| {
        matches!(asked, Request::Report { .. })
    });
    assert_eq!(loaded.len(), 1, "the first program has loaded");
    only_one_is_at(&host, here);

    slow.take(&mut host, open);
    if beside_a_busy_program {
        // It waits behind the first one, and then has the CPU for as long as the test wants.
        host.hold(there);
        let busy = program(&[Step::Load(there)], &[]);
        launch_linux(&mut host, 2, [0; 3], &busy);
    }
    host.let_go(here);
    let next = host.next_request().map(|asked| {
        let what = asked.request;
        slow.take(&mut host, asked);
        what
    });
    let closed = matches!(next, Some(Request::Close { .. }));
    assert!(closed, "an output is closed, and nobody rings: {next:?}");
    let more = host.next_request();
    assert!(more.is_none(), "nothing follows it: {more:?}");
    if beside_a_busy_program {
        only_one_is_at(&host, there);
        host.let_go(there)
    }
    for asked in loaded {
        slow.take(&mut host, asked)
    }
    slow.serve(&mut host, |_, _| ());
    assert!(slow.news.contains(&(1, ENDED)), "{:?}", slow.news);
    stop(host)
}

/// Linux does something there, and we don't yet. So these answer ENOSYS, and the kernel counts them.
#[test]
fn an_unwritten_case_is_counted() {
    alone("calls::an_unwritten_case_is_counted", || {
        let mut host = boot();
        // It asks an output for bytes, and nobody has written how to wait there. Then 5 seconds.
        let data = [1u64 | 1 << 32, 5, 0];
        let (list, time) = (DATA, DATA + 8);
        const O_DIRECT: u32 = 0o40000;
        const O_ASYNC: u32 = 0o20000;
        const O_NOATIME: u32 = 0o1000000;
        const F_GETLK: u32 = 5;
        let set = |fd, flags| call(SYS_FCNTL, [fd, F_SETFL, flags]);
        let unwritten = [
            call(SYS_POLL, [list, 1, 5]),
            call(SYS_POLL, [list, 1, u32::MAX]),
            call(SYS_PPOLL, [list, 1, time]),
            call(SYS_PPOLL, [list, 1, 0]),
            call(SYS_FCNTL, [0, F_GETLK, DATA]),
            set(0, O_NOATIME),
            set(1, O_DIRECT),
            set(1, O_ASYNC),
            set(1, O_NOATIME),
        ];
        let written = [
            (call(SYS_POLL, [list, 1, 0]), 0),
            (set(0, O_DIRECT), no(Errno::EINVAL)),
            (set(0, O_ASYNC), 0),
        ];
        let steps: Vec<_> = unwritten
            .into_iter()
            .chain(written.map(|(step, _)| step))
            .collect();
        let (_, answers) = runs(&mut host, 1, &program(&steps, bytes_of(&data)));
        let mut want = vec![no(Errno::ENOSYS); unwritten.len()];
        want.extend(written.map(|(_, answer)| answer));
        assert_eq!(answers, want, "what isn't written");
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, unwritten.len() as u64);
        let notes = host.trace().concat();
        let noted = notes.iter().filter(|it| it.event == Event::UnknownCall);
        let noted: Vec<_> = noted.map(|it| it.about).collect();
        let calls = [SYS_POLL, SYS_POLL, SYS_PPOLL, SYS_PPOLL];
        let fcntl = [SYS_FCNTL; 5];
        let want: Vec<u64> = calls.iter().chain(&fcntl).map(|&nr| nr.into()).collect();
        assert_eq!(noted, want, "which calls are missing");
        stop(host)
    })
}

/// The names that a program has written, one behind the other. Whatever is behind a zero shows.
pub(crate) fn names(said: &[u8]) -> Vec<String> {
    let name = |one| String::from_utf8_lossy(one).trim_end_matches('\0').into();
    said.chunks(size_of::<ThreadName>()).map(name).collect()
}
/// Its zero may be the last byte before a hole, and nobody looks behind that. A name without a zero ends after 15 bytes. In
/// `carrick-ladder`, `programs_from_the_manuals` compares the rest with real Linux.
#[test]
fn a_name_ends_at_its_zero() {
    alone("calls::a_name_ends_at_its_zero", || {
        let mut host = boot();
        let set = |at: u32| call(SYS_PRCTL, [15, at]);
        // Each time, it writes what it is called now.
        let now = [
            call(SYS_PRCTL, [16, DATA]),
            call(SYS_WRITE, [1, DATA, ThreadName::LONGEST as u32 + 1]),
        ];
        let end = DATA + PAGE as u32;
        let mut data = vec![b'.'; PAGE];
        data[PAGE - 20..].copy_from_slice(b"from here to a hole\0");
        let steps: Vec<_> = [end - 5, end - 1, end - 20, end]
            .into_iter()
            .flat_map(|at| [&[set(at)][..], &now].concat())
            .collect();
        let (said, answers) = runs(&mut host, 1, &program(&steps, &data));
        let long = "from here to a ";
        assert_eq!(names(&said), ["hole", "", long, long]);
        let bad = no(Errno::EFAULT);
        assert_eq!(answers, [0, 0, 16, 0, 0, 16, 0, 0, 16, bad, 0, 16]);
        stop(host)
    })
}

/// They answer what Linux says of an operation that it doesn't know. But Linux knows some of them, or will some day, and those the
/// kernel counts.
#[test]
fn another_operation_of_prctl_is_counted() {
    alone("calls::another_operation_of_prctl_is_counted", || {
        let mut host = boot();
        const SECCOMP: u32 = 21;
        const DROP: u32 = 24;
        const SET_VMA: u32 = 0x5356_4d41;
        let linux_knows = [SECCOMP, DROP, SET_VMA, 999];
        // It gives out its numbers one by one, so it won't come to these for a long time.
        let nobody_does = [0, 1000, u32::MAX];
        let gaps = linux_knows.len();
        let others = [&linux_knows[..], &nobody_does].concat();
        let others = others.into_iter();
        let others: Vec<_> = others
            .map(|operation| call(SYS_PRCTL, [operation, DATA]))
            .collect();
        let written = [
            (call(SYS_PRCTL, [3]), 1),
            (call(SYS_PRCTL, [4, 0]), 0),
            (call(SYS_PRCTL, [3]), 0),
            (call(SYS_PRCTL, [4, 2]), no(Errno::EINVAL)),
            // The flag that huge pages can have. What is behind it has to be 0.
            (call(SYS_PRCTL, [41, 1, 2, 1]), no(Errno::EINVAL)),
            // The same goes for new rights.
            (call(SYS_PRCTL, [38, 1, 1]), no(Errno::EINVAL)),
            (call(SYS_PRCTL, [39, 1]), no(Errno::EINVAL)),
            // PR_SET_PTRACER: EINVAL as on Linux without Yama, and not counted as an unwritten gap.
            (call(SYS_PRCTL, [0x5961_6d61, u32::MAX]), no(Errno::EINVAL)),
        ];
        let steps = [&others[..], &written.map(|(step, _)| step)].concat();
        let (_, answers) = runs(&mut host, 1, &program(&steps, &[]));
        let mut want = vec![no(Errno::EINVAL); others.len()];
        want.extend(written.map(|(_, answer)| answer));
        assert_eq!(answers, want, "what `prctl` says");
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, gaps as u64, "gaps in carrick");
        stop(host)
    })
}

/// Without them, `fcntl` doesn't know the command, and that is no gap in carrick. A lease is no lock.
#[test]
fn locks_go_with_their_feature() {
    alone("calls::locks_go_with_their_feature", || {
        let mut host = boot();
        const LOCKS: [u32; 6] = [5, 6, 7, 36, 37, 38];
        const F_GETLEASE: u32 = 1025;
        let on = |fd, command| call(SYS_FCNTL, [fd, command, DATA]);
        let steps: Vec<_> = LOCKS.map(|lock| on(0, lock)).into();
        let steps = [steps, vec![on(99, LOCKS[0]), on(0, F_GETLEASE)]].concat();
        let without = Features::without([Feature::FileLocks]).unwrap();
        for (job, features, why, gaps) in [
            (1, Features::default(), Errno::ENOSYS, 7),
            (2, without, Errno::EINVAL, 1),
        ] {
            let before = host.counts()[Count::UnknownCall as usize];
            let (_, answers) = runs(&mut host, job, &program_with(features, &steps, &[]));
            let mut want = vec![no(why); LOCKS.len()];
            want.extend([no(Errno::EBADF), no(Errno::ENOSYS)]);
            assert_eq!(answers, want, "with file locks, and without file locks");
            let counted = host.counts()[Count::UnknownCall as usize];
            assert_eq!(counted - before, gaps, "gaps in job {job}");
        }
        let table = Feature::FileLocks.entry().flags;
        assert_eq!(table.len(), LOCKS.len());
        assert!(table.iter().all(|flag| flag.refusal == Some(Errno::EINVAL)));
        stop(host)
    })
}

/// Without it there is no family for it. A type that there isn't is still named first.
#[test]
fn the_internet_goes_with_its_feature() {
    alone("calls::the_internet_goes_with_its_feature", || {
        let mut host = boot();
        const NO_TYPE: u32 = 15;
        let steps = [STREAM, NO_TYPE].map(|kind| call(SYS_SOCKET, [INET, kind, 0]));
        let without = Features::without([Feature::Internet]).unwrap();
        for (job, features, socket) in [
            (1, Features::default(), 3),
            (2, without, no(Errno::EAFNOSUPPORT)),
        ] {
            let (_, answers) = runs(&mut host, job, &program_with(features, &steps, &[]));
            let want = [socket, no(Errno::EINVAL)];
            assert_eq!(answers, want, "with the internet, and without it")
        }
        stop(host)
    })
}
/// `SOCK_NONBLOCK` is the same flag as `O_NONBLOCK`, and `fcntl` shows it. A call that waits although it mustn't would only be noticed once a limit is over.
#[test]
fn a_socket_keeps_its_flag() {
    alone("calls::a_socket_keeps_its_flag", || {
        let mut host = boot();
        const NEVER_WAITS: u32 = 0o4000;
        const F_GETFL: u32 = 3;
        const BOTH: i64 = 2;
        let steps = [
            call(SYS_SOCKET, [INET, STREAM | NEVER_WAITS, 0]),
            call(SYS_FCNTL, [3, F_GETFL]),
            call(SYS_SOCKET, [INET, STREAM, 0]),
            call(SYS_FCNTL, [4, F_GETFL]),
        ];
        let program = program_with(Features::default(), &steps, &[]);
        let (_, answers) = runs(&mut host, 1, &program);
        let want = [3, BOTH | i64::from(NEVER_WAITS), 4, BOTH];
        assert_eq!(answers, want, "the flags of two sockets");
        stop(host)
    })
}
/// No mistake: it guards against one that nobody has thought of. Each part of a pair gives back what it has by a rule with a mistake of its own.
///
/// Each program has a pair with bytes on their way in both directions. It owns the end that its own end closes, and hears there what
/// comes. It closes the other one with some bytes unread.
#[test]
fn pairs_leave_nothing_behind() {
    const ROUNDS: u32 = 1_000;
    const FIOASYNC: u32 = 0x5452;
    const F_SETOWN: u32 = 8;
    // It's process 1, so a signal without a handler does nothing to it.
    const ITSELF: u32 = 1;
    alone("calls::pairs_leave_nothing_behind", || {
        let mut host = boot();
        let steps = [
            call(SYS_SOCKETPAIR, [UNIX, STREAM, 0, SOME_ROOM]),
            call(SYS_FCNTL, [3, F_SETOWN, ITSELF]),
            call(SYS_IOCTL, [3, FIOASYNC, DATA]),
            call(SYS_WRITE, [3, DATA, 100]),
            call(SYS_WRITE, [4, DATA, 100]),
            call(SYS_READ, [4, SOME_ROOM, 1]),
            call(SYS_CLOSE, [4]),
        ];
        let program = program_with(Features::default(), &steps, &[1]);
        let mut next = 1..;
        let has = [(); 2].map(|()| {
            for id in next.by_ref().take(ROUNDS as usize) {
                let (_, answers) = runs(&mut host, id, &program);
                assert_eq!(answers, [0, 0, 0, 100, 100, 1, 0], "a pair of its own")
            }
            host.out()
        });
        assert_eq!(has[0], has[1], "after 1,000 pairs, and after 2,000");
        stop(host)
    })
}
/// A message of one byte with two files, whose numbers are `files`, as it lies at the beginning of a program's data. Each has 96 bytes there.
fn message_with(nth: u32, files: [u32; 2]) -> Vec<u8> {
    const SOCKET_AND_RIGHTS: u64 = 1 << 32 | 1;
    let at = u64::from(DATA + nth * MESSAGE);
    let [pieces, beside] = [at + 56, at + 72];
    let header = [0, 0, pieces, 1, beside, 24, 0, u64::from(NO_MESSAGE), 1];
    let [first, second] = files.map(u64::from);
    let rights = [24, SOCKET_AND_RIGHTS, second << 32 | first];
    [bytes_of(&header), bytes_of(&rights)].concat()
}
const MESSAGE: u32 = 96;
/// Behind all messages: their byte, and room for whatever comes.
const NO_MESSAGE: u32 = DATA + 2048;
const UNIX: u32 = 1;
/// The program sends its message of that number.
fn sends_files(through: u32, nth: u32) -> Step {
    call(SYS_SENDMSG, [through, DATA + nth * MESSAGE, NEVER_WAITS])
}
const NEVER_WAITS: u32 = 0x40;

/// Each program sends both ends of a pipe through a pair, three times. It takes them out once with their numbers and once without, and its end closes the
/// third ones on their way.
///
/// No mistake: it guards against one that nobody has thought of. Each rule about files on their way has a mistake of its own.
#[test]
fn files_through_a_pair_leave_nothing_behind() {
    const ROUNDS: u32 = 1_000;
    alone("calls::files_through_a_pair_leave_nothing_behind", || {
        let mut host = boot();
        let data = [message_with(0, [5, 6]), message_with(1, [0, 0])].concat();
        let steps = [
            call(SYS_SOCKETPAIR, [UNIX, STREAM, 0, NO_MESSAGE]),
            call(SYS_PIPE, [NO_MESSAGE]),
            sends_files(3, 0),
            sends_files(3, 0),
            sends_files(3, 0),
            call(SYS_RECVMSG, [4, DATA + MESSAGE, NEVER_WAITS]),
            call(SYS_READ, [4, NO_MESSAGE, 100]),
        ];
        let program = program_with(Features::default(), &steps, &data);
        let mut next = 1..;
        let has = [(); 2].map(|()| {
            for id in next.by_ref().take(ROUNDS as usize) {
                let (_, answers) = runs(&mut host, id, &program);
                assert_eq!(answers, [0, 0, 1, 1, 1, 1, 1], "three messages")
            }
            host.out()
        });
        assert_eq!(has[0], has[1], "after 1,000 programs, and after 2,000");
        stop(host)
    })
}
/// The reader's end goes while a message with files is on its way in: its sender stands at the byte, and has the turn. Nobody would ever read them, so they are
/// closed at once, and not only once the sender's end goes too. The sender sees that: nobody else can write to the pipe then.
#[test]
fn files_for_an_end_that_has_gone_are_closed() {
    alone("calls::files_for_an_end_that_has_gone_are_closed", || {
        let (gate, byte) = (DATA + PAGE as u32, DATA + 2 * PAGE as u32);
        let [sender, reader, from_the_pipe, to_the_pipe] = [3, 4, 5, 6];
        let close = |which| call(SYS_CLOSE, [which]);
        let pair_and_pipe = [
            call(SYS_SOCKETPAIR, [UNIX, STREAM, 0, NO_MESSAGE]),
            call(SYS_PIPE, [NO_MESSAGE]),
        ];
        let child = [
            close(reader),
            sends_files(sender, 0),
            close(to_the_pipe),
            call(SYS_READ, [from_the_pipe, NO_MESSAGE, 1]),
        ];
        let parent = [
            close(to_the_pipe),
            Step::Load(gate.into()),
            close(reader),
            call(SYS_WAIT4, [u32::MAX, 0, 0, 0]),
        ];
        let steps = [&pair_and_pipe[..], &forks(&child, &parent)].concat();
        let mut data = message_with(0, [to_the_pipe, to_the_pipe]);
        // Its byte has a page of its own.
        data.splice(56..64, bytes_of(&[u64::from(byte)]).iter().copied());
        data.resize(3 * PAGE, 0);

        let mut host = boot();
        host.hold(gate.into());
        host.hold(byte.into());
        let mut slow = Slow::new(ROOM);
        launch_linux(&mut host, 1, [0, 1, 0], &program(&steps, &data));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held().len(), 2, "the sender is at its byte");
        host.let_go(gate.into());
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, byte.into());
        host.let_go(byte.into());
        slow.serve(&mut host, |_, _| ());
        let end = Some(&(1, ENDED));
        assert_eq!(slow.news.last(), end, "the pipe has nobody who writes");
        let mut answers = core::mem::take(&mut *ANSWERS.lock().unwrap());
        answers.sort_unstable();
        // The fork says 0 and 2, and the parent waits for 2. The message has gone. All else is 0.
        assert_eq!(answers, [0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 2]);
        stop(host)
    })
}
/// As `unix_rights_many` in `programs` says it of a user of Linux, and here it's a container: no message with files goes any more once more of them are on
/// their way than a program may have open. They count until somebody reads them, or nobody can.
///
/// That program becomes a user of its own, and nobody can do that in carrick yet (slice 7).
#[test]
fn a_container_has_only_so_many_files_on_their_way() {
    alone(
        "calls::a_container_has_only_so_many_files_on_their_way",
        || {
            const RLIMIT_NOFILE: u32 = 7;
            const MOST: u64 = 4;
            let mut host = boot();
            // Two files in each message: both ends of a pipe.
            let data = [message_with(0, [7, 8]), bytes_of(&[MOST, MOST]).to_vec()].concat();
            let begins = [
                call(SYS_SOCKETPAIR, [UNIX, STREAM, 0, NO_MESSAGE]),
                call(SYS_SOCKETPAIR, [UNIX, STREAM, 0, NO_MESSAGE]),
                call(SYS_PIPE, [NO_MESSAGE]),
                call(SYS_PRLIMIT64, [0, RLIMIT_NOFILE, DATA + MESSAGE, 0]),
            ];
            let (refused, goes) = (no(Errno::ETOOMANYREFS), 1);
            let (one, another) = (sends_files(3, 0), sends_files(5, 0));
            let then = [
                (one, goes),
                (one, goes),
                // Four are as many as it may have open, and not more.
                (one, goes),
                (one, refused),
                (another, refused),
                (call(SYS_READ, [4, NO_MESSAGE, 1]), 1),
                (one, goes),
                (one, refused),
                // Nobody can read them any more.
                (call(SYS_CLOSE, [4]), 0),
                (another, goes),
            ];
            let (calls, want): (Vec<_>, Vec<_>) = then.into_iter().unzip();
            let steps = [&begins[..], &calls].concat();
            let (_, answers) = runs(
                &mut host,
                1,
                &program_with(Features::default(), &steps, &data),
            );
            assert_eq!(answers[begins.len()..], want);
            stop(host)
        },
    )
}
/// An end of a pair goes through another pair, and never more than one deep: `docs/linux.md`. Once it has arrived, or its message has gone, it's free again.
#[test]
fn no_ring_of_ends_comes_about() {
    alone("calls::no_ring_of_ends_comes_about", || {
        let mut host = boot();
        // Three pairs. What goes into the second of each comes out of the first.
        let [a, to_a, b, to_b, c, to_c] = [3, 4, 5, 6, 7, 8];
        let [of_a, of_b, of_c] = [0, 1, 2];
        let data = [
            message_with(of_a, [a, a]),
            message_with(of_b, [0, b]),
            message_with(of_c, [c, c]),
        ]
        .concat();
        let pairs = [call(SYS_SOCKETPAIR, [UNIX, STREAM, 0, NO_MESSAGE]); 3];
        let reads = |from| call(SYS_RECVFROM, [from, NO_MESSAGE, 100, NEVER_WAITS]);
        let (refused, goes) = (no(Errno::ETOOMANYREFS), 1);
        let cases: [(&str, &[(Step, i64)]); 4] = [
            (
                "an end through its own pair",
                &[
                    (sends_files(to_a, of_a), refused),
                    // Nothing of that is left.
                    (sends_files(to_a, of_b), goes),
                    (reads(a), 1),
                    (sends_files(to_b, of_a), goes),
                ],
            ),
            (
                "an end to one that is on its way",
                &[
                    (sends_files(to_a, of_b), goes),
                    (sends_files(to_b, of_c), refused),
                    // Not even one of its files has gone.
                    (sends_files(to_a, of_c), goes),
                    (reads(a), 1),
                    (reads(a), 1),
                    (sends_files(to_b, of_c), goes),
                ],
            ),
            (
                "an end that has another one on its way to it",
                &[
                    (sends_files(to_a, of_b), goes),
                    (sends_files(to_c, of_a), refused),
                    (sends_files(to_c, of_b), goes),
                    (reads(a), 1),
                    (sends_files(to_c, of_a), goes),
                ],
            ),
            (
                "the reader's end goes with a message in it",
                &[
                    (sends_files(to_a, of_b), goes),
                    (call(SYS_CLOSE, [a]), 0),
                    (sends_files(to_b, of_c), goes),
                ],
            ),
        ];
        for (nth, (what, steps)) in cases.into_iter().enumerate() {
            let (calls, want): (Vec<_>, Vec<_>) = steps.iter().copied().unzip();
            let steps = [&pairs[..], &calls].concat();
            let program = program_with(Features::default(), &steps, &data);
            let (_, answers) = runs(&mut host, nth as u32 + 1, &program);
            assert_eq!(answers[3..], want, "{what}")
        }
        // The pair is full, and the message finds no room. So nobody is on his way, and both ends may do anything.
        let steps = [
            &pairs[..],
            &[
                call(SYS_SENDTO, [to_a, DATA, PAGE as u32, NEVER_WAITS]),
                Step::Repeat {
                    back: 1,
                    times: 700,
                },
                sends_files(to_a, of_b),
                sends_files(to_b, of_c),
                reads(b),
                sends_files(to_c, of_a),
            ],
        ]
        .concat();
        let program = program_with(Features::default(), &steps, &data);
        let (_, answers) = runs(&mut host, 9, &program);
        let last = &answers[answers.len() - 4..];
        let want = [no(Errno::EAGAIN), goes, 1, goes];
        assert_eq!(last, want, "there is no room for a message");
        stop(host)
    })
}
/// A connection without a byte. `MSG_DONTWAIT` counts for its one call, and whoever forgets it sleeps for ever.
#[test]
fn a_call_that_mustnt_wait_says_so() {
    alone("calls::a_call_that_mustnt_wait_says_so", || {
        let mut host = boot();
        const NEVER_WAITS: u32 = 0x40;
        const SERVER: u32 = 3;
        const CLIENT: u32 = 4;
        let steps = [
            call(SYS_SOCKET, [INET, STREAM, 0]),
            call(SYS_BIND, [SERVER, DATA, 16]),
            call(SYS_LISTEN, [SERVER, 1]),
            call(SYS_SOCKET, [INET, STREAM, 0]),
            call(SYS_CONNECT, [CLIENT, DATA, 16]),
            call(SYS_RECVFROM, [CLIENT, DATA, 1, NEVER_WAITS]),
        ];
        let program = program_with(Features::default(), &steps, &HERE);
        let (_, answers) = runs(&mut host, 1, &program);
        let want = [3, 0, 0, 4, 0, no(Errno::EAGAIN)];
        assert_eq!(answers, want, "a connection without a byte");
        stop(host)
    })
}
/// What the steps of [`sleeps_in_poll`] find: a pipe, and behind it their own sockets. `HERE` is a port above those of the system, at 127.0.0.1: ip(7).
const SOCKET: u32 = 5;
const HERE: [u8; 16] = [2, 0, 0x1f, 0x90, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
/// A child sleeps in this call. Once it's that far, its parent does this, and waits for its end. These are the answers after the `fork`.
///
/// There is one CPU, and the clock stands. So no turn ends early: the child has the CPU from its byte in the pipe until it sleeps, and its parent has it for
/// all that it does then.
fn sleeps_in(data: &[u8], before: &[Step], child: Step, then: &[Step]) -> Vec<i64> {
    let child = [call(SYS_WRITE, [4, DATA, 1]), child];
    let it_sleeps = [call(SYS_READ, [3, SOME_ROOM, 1])];
    let it_has_gone = [call(SYS_WAIT4, [u32::MAX, 0, 0, 0])];
    let parent = [&it_sleeps, then, &it_has_gone].concat();
    let pipe = [call(SYS_PIPE, [SOME_ROOM])];
    let steps = [&pipe, before, &forks(&child, &parent)].concat();
    let mut host = boot_on(1);
    host.stop_the_clock();
    let (_, mut answers) = runs(&mut host, 1, &program(&steps, data));
    stop(host);
    answers.split_off(before.len() + 1)
}
const SOME_ROOM: u32 = DATA + 32;
/// It sleeps in `poll` at this socket until one of these events is there.
fn sleeps_in_poll(before: &[Step], (socket, events): (u8, u8), then: Step) -> Vec<i64> {
    const FOR_EVER: u32 = u32::MAX;
    let data = [&HERE[..], &[socket, 0, 0, 0, events, 0, 0, 0]].concat();
    let polled = DATA + HERE.len() as u32;
    let polls = call(SYS_POLL, [polled, 1, FOR_EVER]);
    sleeps_in(&data, before, polls, &[then])
}
/// The child's 0 and the parent's number from the `fork`, the byte from both, what the parent has done, and only then the child's call. It's process 2.
fn comes_to(answer: i64) -> [i64; 7] {
    [0, 2, 1, 1, answer, 1, 2]
}
const INET: u32 = 2;
const STREAM: u32 = 1;
/// Three bytes of eight are there when it begins to read, and the others come once it sleeps: `MSG_WAITALL` of recv(2).
#[test]
fn a_read_that_wants_all_waits_for_the_rest() {
    const WAITS_FOR_ALL: u32 = 0x100;
    const SERVER: u32 = SOCKET + 2;
    alone("calls::a_read_that_wants_all_waits_for_the_rest", || {
        let sends = |bytes| call(SYS_SENDTO, [SOCKET + 1, DATA, bytes, 0]);
        let before = [
            call(SYS_SOCKET, [INET, STREAM, 0]),
            call(SYS_BIND, [SOCKET, DATA, 16]),
            call(SYS_LISTEN, [SOCKET, 1]),
            call(SYS_SOCKET, [INET, STREAM, 0]),
            call(SYS_CONNECT, [SOCKET + 1, DATA, 16]),
            call(SYS_ACCEPT, [SOCKET, 0, 0]),
            sends(3),
        ];
        let reads = call(SYS_RECVFROM, [SERVER, SOME_ROOM, 8, WAITS_FOR_ALL]);
        let answers = sleeps_in(&HERE, &before, reads, &[sends(5)]);
        // Its parent has sent them before it goes on.
        let want = [0, 2, 1, 1, 5, 8, 2];
        assert_eq!(answers, want, "three are there, and five come later")
    })
}
/// At the client of these.
const READS: Step = Step::Call([
    SYS_RECVFROM as u64,
    (SOCKET + 1) as u64 | (SOME_ROOM as u64) << 32,
    8,
]);
/// A child reads or writes at a socket, and its connection breaks. Before the child runs again, its parent has heard that and connected the socket anew,
/// and then it does this: that is what comes back from here, with the child's answer before the last. Whatever is there by then is for the next connection.
fn sleeps_beside_the_next_connect(fills: &[(Step, i64)], child: Step, then: &[Step]) -> Vec<i64> {
    const F_SETFL: u32 = 4;
    const NEVER_WAITS: u32 = 0x800;
    const CLIENT: u32 = SOCKET + 1;
    const SERVER: u32 = SOCKET + 2;
    const MUSTNT_WAIT: u32 = 0x40;
    let may_wait = |flags| call(SYS_FCNTL, [CLIENT, F_SETFL, flags]);
    let connects = || call(SYS_CONNECT, [CLIENT, DATA, 16]);
    let before = [
        call(SYS_SOCKET, [INET, STREAM, 0]),
        call(SYS_BIND, [SOCKET, DATA, 16]),
        call(SYS_LISTEN, [SOCKET, 2]),
        call(SYS_SOCKET, [INET, STREAM | NEVER_WAITS, 0]),
        connects(),
        may_wait(0),
    ];
    let before = [
        &before[..],
        &fills.iter().map(|(step, _)| *step).collect::<Vec<_>>(),
    ]
    .concat();
    // There is a byte that nobody has read.
    let breaks = [
        call(SYS_ACCEPT, [SOCKET, 0, 0]),
        call(SYS_SENDTO, [CLIENT, DATA, 1, MUSTNT_WAIT]),
        call(SYS_CLOSE, [SERVER]),
    ];
    let again = [may_wait(NEVER_WAITS), connects(), connects()];
    let all = [&breaks, &again, &breaks[..1], then].concat();
    let mut answers = sleeps_in(&HERE, &before, child, &all);
    let later = answers.split_off(4);
    assert_eq!(answers, [0, 2, 1, 1], "the fork, and a byte when it begins");
    let (first, rest) = later.split_at(all.len() - then.len());
    let (broke, begins) = (no(Errno::ECONNRESET), no(Errno::EINPROGRESS));
    let sent = if fills.is_empty() {
        1
    } else {
        no(Errno::EAGAIN)
    };
    let want = [SERVER.into(), sent, 0, 0, broke, begins, SERVER.into()];
    assert_eq!(first, want, "it breaks, and is connected again");
    rest.to_vec()
}
/// A byte is there for the next one. Linux says EPIPE of this *(record: `tcp_next_connect`)*.
#[test]
fn a_read_from_before_ends_beside_the_next_connection() {
    alone(
        "calls::a_read_from_before_ends_beside_the_next_connection",
        || {
            let sends = call(SYS_SENDTO, [SOCKET + 2, DATA, 1, 0]);
            let answers = sleeps_beside_the_next_connect(&[], READS, &[sends]);
            let want = [1, no(Errno::EPIPE), 2];
            assert_eq!(answers, want, "its own connection is over");
        },
    )
}
/// There is room at the next one, and the child finds none at its own. Somebody has heard of the break already, so it's EPIPE.
#[test]
fn a_write_from_before_ends_beside_the_next_connection() {
    const PLACE: u32 = 0x1000_0000;
    const A_LOT: u32 = 4 << 20;
    const MUSTNT_WAIT: u32 = 0x40;
    const NO_SIGNAL: u32 = 0x4000;
    alone(
        "calls::a_write_from_before_ends_beside_the_next_connection",
        || {
            let fills = [
                // Private, without a file, and there.
                (maps(PLACE, A_LOT, 3, 0x32, 0xff, 0), PLACE.into()),
                (
                    call(SYS_SENDTO, [SOCKET + 1, PLACE, A_LOT, MUSTNT_WAIT]),
                    640 * PAGE as i64,
                ),
            ];
            let writes = call(SYS_SENDTO, [SOCKET + 1, DATA, 1, NO_SIGNAL]);
            let sends = call(SYS_SENDTO, [SOCKET + 2, DATA, 1, 0]);
            let answers = sleeps_beside_the_next_connect(&fills, writes, &[sends]);
            assert_eq!(
                answers,
                [1, no(Errno::EPIPE), 2],
                "its own connection is over"
            );
        },
    )
}
/// Nobody has heard of the break before the child does, and the socket connects to nobody yet.
#[test]
fn a_read_hears_the_error_of_its_own_connection() {
    alone(
        "calls::a_read_hears_the_error_of_its_own_connection",
        || {
            let before = [
                call(SYS_SOCKET, [INET, STREAM, 0]),
                call(SYS_BIND, [SOCKET, DATA, 16]),
                call(SYS_LISTEN, [SOCKET, 2]),
                call(SYS_SOCKET, [INET, STREAM, 0]),
                call(SYS_CONNECT, [SOCKET + 1, DATA, 16]),
            ];
            let breaks = [
                call(SYS_ACCEPT, [SOCKET, 0, 0]),
                call(SYS_SENDTO, [SOCKET + 1, DATA, 1, 0]),
                call(SYS_CLOSE, [SOCKET + 2]),
            ];
            let answers = sleeps_in(&HERE, &before, READS, &breaks);
            let want = [0, 2, 1, 1, 7, 1, 0, no(Errno::ECONNRESET), 2];
            assert_eq!(answers, want, "nobody else has heard it")
        },
    )
}
/// The next one breaks too, and nobody has heard of that yet.
#[test]
fn a_read_from_before_hears_no_later_error() {
    alone("calls::a_read_from_before_hears_no_later_error", || {
        let sends = call(SYS_SENDTO, [SOCKET + 1, DATA, 1, 0]);
        let answers = {
            let breaks = [sends, call(SYS_CLOSE, [SOCKET + 2])];
            sleeps_beside_the_next_connect(&[], READS, &breaks)
        };
        let want = [1, 0, no(Errno::EPIPE), 2];
        assert_eq!(answers, want, "that error is for others");
    })
}
/// `MSG_PEEK` and `MSG_TRUNC` together, of recv(2).
#[test]
fn a_count_leaves_the_bytes() {
    alone("calls::a_count_leaves_the_bytes", || {
        const COUNTS: u32 = 0x2 | 0x20;
        let counts = call(SYS_RECVFROM, [5, SOME_ROOM, 8, COUNTS]);
        let steps = [
            call(SYS_SOCKET, [INET, STREAM, 0]),
            call(SYS_BIND, [3, DATA, 16]),
            call(SYS_LISTEN, [3, 1]),
            call(SYS_SOCKET, [INET, STREAM, 0]),
            call(SYS_CONNECT, [4, DATA, 16]),
            call(SYS_ACCEPT, [3, 0, 0]),
            call(SYS_SENDTO, [4, DATA, 3, 0]),
            call(SYS_SHUTDOWN, [4, 1]),
            counts,
            counts,
        ];
        let mut host = boot_on(1);
        let (_, answers) = runs(&mut host, 1, &program(&steps, &HERE));
        assert_eq!(answers, [3, 0, 0, 4, 0, 5, 3, 0, 3, 3], "asked twice");
        stop(host)
    })
}
/// A child sleeps in a connect at a full queue. Its parent calls that off, and connects the socket anew, before the child runs again. What comes of that
/// connect is for whoever asks next, and the child hears what it hears if another one was faster.
#[test]
fn a_connect_from_before_hears_nothing_of_the_next_one() {
    const NEVER_WAITS: u32 = 0x800;
    const LATE: u32 = SOCKET + 2;
    alone(
        "calls::a_connect_from_before_hears_nothing_of_the_next_one",
        || {
            let connects = |of| call(SYS_CONNECT, [of, DATA, 16]);
            let accepts = call(SYS_ACCEPT, [SOCKET, 0, 0]);
            let before = [
                call(SYS_SOCKET, [INET, STREAM, 0]),
                call(SYS_BIND, [SOCKET, DATA, 16]),
                call(SYS_LISTEN, [SOCKET, 0]),
                call(SYS_SOCKET, [INET, STREAM, 0]),
                connects(SOCKET + 1),
                call(SYS_SOCKET, [INET, STREAM, 0]),
            ];
            let then = [
                call(SYS_SHUTDOWN, [LATE, 2]),
                call(SYS_FCNTL, [LATE, 4, NEVER_WAITS]),
                connects(LATE),
                accepts,
                accepts,
            ];
            let answers = sleeps_in(&HERE, &before, connects(LATE), &then);
            let [child, waited] = [no(Errno::EPIPE), 2];
            let begins = no(Errno::EINPROGRESS);
            let want = [0, 2, 1, 1, 0, 0, begins, 8, 9, child, waited];
            assert_eq!(answers, want, "its own connect was called off");
        },
    )
}
/// `SO_RCVTIMEO` and `SO_SNDTIMEO` are a hundredth of a second, and nobody comes. Real Linux has the rest, in `tcp_time_limits`.
#[test]
fn a_call_with_a_limit_comes_back() {
    const LIMIT: u32 = DATA + 16;
    const LISTENER: u32 = 3;
    const CLIENT: u32 = 4;
    const LATE: u32 = 5;
    alone("calls::a_call_with_a_limit_comes_back", || {
        let has_limit = |of, option| call(SYS_SETSOCKOPT, [of, 1, option, LIMIT, 16]);
        let (reads, writes) = (|of| has_limit(of, 20), |of| has_limit(of, 21));
        let new = call(SYS_SOCKET, [INET, STREAM, 0]);
        let connects = |of| call(SYS_CONNECT, [of, DATA, 16]);
        let steps = [
            (new, 3),
            (reads(LISTENER), 0),
            (call(SYS_BIND, [LISTENER, DATA, 16]), 0),
            (call(SYS_LISTEN, [LISTENER, 0]), 0),
            (call(SYS_ACCEPT, [LISTENER, 0, 0]), no(Errno::EAGAIN)),
            (new, 4),
            (reads(CLIENT), 0),
            (connects(CLIENT), 0),
            (
                call(SYS_RECVFROM, [CLIENT, SOME_ROOM, 1, 0]),
                no(Errno::EAGAIN),
            ),
            // There is room for one who waits to be accepted.
            (new, 5),
            (writes(LATE), 0),
            (connects(LATE), no(Errno::EINPROGRESS)),
            (connects(LATE), no(Errno::EALREADY)),
        ];
        let a_hundredth = [0u64, 10_000];
        let data = [&HERE[..], bytes_of(&a_hundredth)].concat();
        let mut host = boot_on(1);
        host.let_the_clock_run();
        let (_, answers) = runs(&mut host, 1, &program(&steps.map(|(step, _)| step), &data));
        assert_eq!(answers, steps.map(|(_, answer)| answer));
        stop(host)
    })
}
/// `SO_RCVBUF`, `TCP_KEEPIDLE` and `IP_TOS` are some that Linux knows: socket(7), tcp(7), ip(7). Nobody here does, and that is counted.
#[test]
fn an_option_that_nobody_has_written_is_counted() {
    alone(
        "calls::an_option_that_nobody_has_written_is_counted",
        || {
            let mut host = boot();
            const MISSING: [[u32; 2]; 3] = [[1, 8], [6, 4], [0, 1]];
            const NO_OPTION: [u32; 2] = [1, 9999];
            const NO_LEVEL: [u32; 2] = [255, 1];
            const NO_DELAY: [u32; 2] = [6, 1];
            let all = [&MISSING[..], &[NO_OPTION, NO_LEVEL, NO_DELAY]].concat();
            let asks = |[level, option]: [u32; 2]| {
                call(SYS_GETSOCKOPT, [3, level, option, DATA, DATA + 4])
            };
            let socket = [call(SYS_SOCKET, [INET, STREAM, 0])];
            let steps = [socket.into(), all.into_iter().map(asks).collect::<Vec<_>>()].concat();
            let (_, answers) = runs(&mut host, 1, &program(&steps, &[0, 0, 0, 0, 4]));
            let [no_option, no_level] = [no(Errno::ENOPROTOOPT), no(Errno::EOPNOTSUPP)];
            let want = [3, no_option, no_option, no_level, no_option, no_level, 0];
            assert_eq!(answers, want);
            let counted = host.counts()[Count::UnknownCall as usize];
            assert_eq!(counted, MISSING.len() as u64, "gaps in carrick");
            stop(host)
        },
    )
}
/// `MSG_NOSIGNAL` of send(2). It's a child, because SIGPIPE doesn't end process 1. That one ends without the flag is in the record of `tcp_told`.
#[test]
fn whoever_wants_no_signal_goes_on() {
    alone("calls::whoever_wants_no_signal_goes_on", || {
        const NO_SIGNAL: u32 = 0x4000;
        let child = [
            call(SYS_SENDTO, [3, DATA, 1, NO_SIGNAL]),
            call(SYS_GETPID, []),
        ];
        let parent = [call(SYS_WAIT4, [u32::MAX, 0, 0, 0])];
        let socket = [call(SYS_SOCKET, [INET, STREAM, 0])];
        let steps = [&socket[..], &forks(&child, &parent)].concat();
        let mut host = boot_on(1);
        let (_, mut answers) = runs(&mut host, 1, &program(&steps, &HERE));
        stop(host);
        // Who says first how the `fork` went is nobody's business here.
        answers.sort();
        let want = [no(Errno::EPIPE), 0, 2, 2, 2, 3];
        assert_eq!(answers, want, "it has heard EPIPE, and goes on")
    })
}
#[test]
fn a_process_sleeps_in_poll_until_a_client_comes() {
    const POLLIN: u8 = 1;
    alone(
        "calls::a_process_sleeps_in_poll_until_a_client_comes",
        || {
            let before = [
                call(SYS_SOCKET, [INET, STREAM, 0]),
                call(SYS_BIND, [SOCKET, DATA, 16]),
                call(SYS_LISTEN, [SOCKET, 1]),
                call(SYS_SOCKET, [INET, STREAM, 0]),
            ];
            let comes = call(SYS_CONNECT, [SOCKET + 1, DATA, 16]);
            let answers = sleeps_in_poll(&before, (SOCKET as u8, POLLIN), comes);
            assert_eq!(
                answers,
                comes_to(0),
                "the client comes, and the server hears of it"
            )
        },
    )
}
/// The queue has one place, and somebody is there. The next client gets in once that one is accepted.
#[test]
fn a_process_sleeps_in_poll_until_it_is_connected() {
    const POLLOUT: u8 = 4;
    const NEVER_WAITS: u32 = 0o4000;
    alone(
        "calls::a_process_sleeps_in_poll_until_it_is_connected",
        || {
            let before = [
                call(SYS_SOCKET, [INET, STREAM, 0]),
                call(SYS_BIND, [SOCKET, DATA, 16]),
                call(SYS_LISTEN, [SOCKET, 0]),
                call(SYS_SOCKET, [INET, STREAM, 0]),
                call(SYS_CONNECT, [SOCKET + 1, DATA, 16]),
                call(SYS_SOCKET, [INET, STREAM | NEVER_WAITS, 0]),
                call(SYS_CONNECT, [SOCKET + 2, DATA, 16]),
            ];
            let accept = call(SYS_ACCEPT, [SOCKET, 0, 0]);
            let answers = sleeps_in_poll(&before, (SOCKET as u8 + 2, POLLOUT), accept);
            assert_eq!(
                answers,
                comes_to(8),
                "one is accepted, and the next one hears that it's in"
            )
        },
    )
}
/// Without them, whatever would give or take such a descriptor doesn't know the flag. That is no gap in carrick.
#[test]
fn pidfds_go_with_their_feature() {
    alone("calls::pidfds_go_with_their_feature", || {
        let mut host = boot();
        const CLONE_PIDFD: u32 = 0x1000;
        const SIGCHLD: u32 = 17;
        const P_PIDFD: u32 = 3;
        const WEXITED: u32 = 4;
        const CLOSED: u32 = 99;
        // Nobody says where the descriptor goes.
        let record = [CLONE_PIDFD, 0, 0, 0, SIGCHLD, 0, 0, 0, 0, 0, 0].map(u64::from);
        let steps = [
            call(SYS_CLONE, [CLONE_PIDFD | SIGCHLD, 0, 0, 0]),
            call(SYS_CLONE3, [DATA, 88]),
            call(SYS_WAITID, [P_PIDFD, CLOSED, 0, WEXITED]),
        ];
        let without = Features::without([Feature::PidFds]).unwrap();
        let nothing = no(Errno::EINVAL);
        // A child's registers already have its 0 when the place turns out to be nowhere.
        let with = [0, no(Errno::EFAULT), 0, no(Errno::EFAULT), no(Errno::EBADF)];
        for (job, features, want) in [
            (1, Features::default(), &with[..]),
            (2, without, &[nothing; 3]),
        ] {
            let program = program_with(features, &steps, bytes_of(&record));
            let (_, answers) = runs(&mut host, job, &program);
            assert_eq!(answers, want, "with pidfds, and without pidfds")
        }
        let table = Feature::PidFds.entry().flags;
        let ours = table.iter().filter(|flag| flag.call != "io_uring_enter");
        assert!(
            ours.into_iter()
                .all(|flag| flag.refusal == Some(Errno::EINVAL))
        );
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, 0, "gaps in carrick");
        stop(host)
    })
}

/// The last page that a program has. All of it is there, and `mprotect` goes on behind it. That's an error, and the page has its
/// new rights all the same. The program `orders` in `carrick-ladder` asks Linux.
#[test]
fn a_right_reaches_to_the_last_page() {
    alone("calls::a_right_reaches_to_the_last_page", || {
        let mut host = boot();
        const PAGE: u64 = 4096;
        const LAST: u64 = UserVa::END - PAGE;
        const READ: u32 = 1;
        const WRITE: u32 = 2;
        // Private, of zeros, and only if nothing is there. The stack may be.
        const NEW: u32 = 0x10_0022;
        let steps = [
            far(SYS_MMAP, LAST, PAGE, [READ | WRITE, NEW]),
            far(SYS_MPROTECT, LAST, PAGE, [READ | WRITE, 0]),
            far(SYS_FSTAT, 1, LAST, [0, 0]),
            far(SYS_MPROTECT, LAST, 2 * PAGE, [READ, 0]),
            far(SYS_FSTAT, 1, LAST, [0, 0]),
        ];
        let (_, answers) = runs(&mut host, 1, &program(&steps, &[]));
        let want = [0, 0, no(Errno::ENOMEM), no(Errno::EFAULT)];
        assert_eq!(answers[1..], want, "at a program's last page");
        stop(host)
    })
}

/// The same as on Linux. `descriptors` in `carrick-ladder` asks it.
#[test]
fn the_first_mistake_counts() {
    alone("calls::the_first_mistake_counts", || {
        let mut host = boot();
        const MISSING: u32 = 99;
        const LIMIT: u32 = 1024;
        const F_DUPFD: u32 = 0;
        const NOWHERE: u32 = 0;
        let rows = [
            (call(SYS_WRITE, [0, DATA, 1]), Err(Errno::EBADF)),
            (call(SYS_WRITEV, [0, 8, 1025]), Err(Errno::EBADF)),
            (call(SYS_WRITEV, [1, 8, 1025]), Err(Errno::EINVAL)),
            (call(SYS_WRITEV, [1, 8, 1]), Err(Errno::EFAULT)),
            (call(SYS_READ, [1, DATA, 1]), Err(Errno::EBADF)),
            (call(SYS_READ, [0, DATA, 1]), Ok(0)),
            (call(SYS_FSTAT, [MISSING, NOWHERE]), Err(Errno::EBADF)),
            (call(SYS_FSTAT, [1, NOWHERE]), Err(Errno::EFAULT)),
            (call(SYS_DUP3, [MISSING, MISSING, 1]), Err(Errno::EINVAL)),
            (call(SYS_DUP3, [u32::MAX, LIMIT, 1]), Err(Errno::EINVAL)),
            (call(SYS_DUP3, [1, LIMIT, 0]), Err(Errno::EBADF)),
            (call(SYS_DUP2, [1, 1]), Ok(1)),
            (call(SYS_DUP2, [MISSING, MISSING]), Err(Errno::EBADF)),
            (call(SYS_FCNTL, [MISSING, 999]), Err(Errno::EBADF)),
            (call(SYS_FCNTL, [0, 999]), Err(Errno::EINVAL)),
            (
                call(SYS_FCNTL, [MISSING, F_DUPFD, LIMIT]),
                Err(Errno::EBADF),
            ),
            (call(SYS_FCNTL, [0, F_DUPFD, LIMIT]), Err(Errno::EINVAL)),
            (call(SYS_FCNTL, [0, F_DUPFD, LIMIT - 1]), Ok(1023)),
            (call(SYS_FCNTL, [0, F_DUPFD, LIMIT - 1]), Err(Errno::EMFILE)),
            (call(SYS_CLOSE_RANGE, [3, u32::MAX, 0]), Ok(0)),
            (call(SYS_CLOSE, [1023]), Err(Errno::EBADF)),
            (call(SYS_POLL, [8, LIMIT + 1, 0]), Err(Errno::EINVAL)),
            (call(SYS_POLL, [8, 1, 0]), Err(Errno::EFAULT)),
            (call(SYS_PPOLL, [8, LIMIT + 1, 8]), Err(Errno::EFAULT)),
        ];
        let steps: Vec<_> = rows.iter().map(|(step, _)| *step).collect();
        let (_, answers) = runs(&mut host, 1, &program(&steps, &[]));
        let want: Vec<_> = rows
            .iter()
            .map(|(_, want)| want.unwrap_or_else(no))
            .collect();
        assert_eq!(answers, want, "Linux's order");
        stop(host)
    })
}

/// Real `dup2` and `dup3` syscalls over an already-open descriptor allocate no memory,
/// close the old file (pipe write end -> EOF) exactly once, and apply `O_CLOEXEC`.
#[test]
fn dup2_and_dup3_over_an_open_descriptor_need_no_memory() {
    const F_GETFD: u32 = 1;
    const FD_CLOEXEC: i64 = 1;
    const O_CLOEXEC: u32 = 0o2_000_000;
    const PIPE_READ: u32 = 3;
    const PIPE_WRITE: u32 = 4;
    alone(
        "calls::dup2_and_dup3_over_an_open_descriptor_need_no_memory",
        || {
            let mut host = boot();
            let ends = DATA + 1024;
            let buf = DATA + 1040;
            let go = DATA + 1056;
            let done = DATA + 1064;
            let steps = [
                call(SYS_PIPE, [ends]),
                Step::Load(go.into()),
                // Overwrite sole write end (fd 4) with fd 0 using dup2: clears cloexec, closes pipe write end.
                call(SYS_DUP2, [0, PIPE_WRITE]),
                call(SYS_FCNTL, [PIPE_WRITE, F_GETFD]),
                // Reading from pipe read end must see EOF (0) immediately, proving old fd 4 was closed.
                call(SYS_READ, [PIPE_READ, buf, 1]),
                // Overwrite open fd 4 with dup3 + O_CLOEXEC.
                call(SYS_DUP3, [0, PIPE_WRITE, O_CLOEXEC]),
                call(SYS_FCNTL, [PIPE_WRITE, F_GETFD]),
                // Overwrite open fd 4 with dup2: clears O_CLOEXEC.
                call(SYS_DUP2, [0, PIPE_WRITE]),
                call(SYS_FCNTL, [PIPE_WRITE, F_GETFD]),
                // Same descriptor twice with dup2: no-op.
                call(SYS_DUP2, [PIPE_WRITE, PIPE_WRITE]),
                Step::Load(done.into()),
            ];
            let program = program(&steps, &[]);
            host.hold(go.into());
            host.hold(done.into());
            let mut slow = Slow::new(ROOM);
            launch_linux(&mut host, 1, [0, 1, 0], &program);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(host.held().len(), 1, "stopped before dup2");
            let before = host.counts()[Count::PieceOut as usize];
            host.let_go(go.into());
            slow.serve(&mut host, |_, _| ());
            assert_eq!(host.held().len(), 1, "stopped after dup2/dup3");
            let after = host.counts()[Count::PieceOut as usize];
            host.let_go(done.into());
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(1, ENDED)));
            assert_eq!(
                after, before,
                "dup2/dup3 over an open descriptor must take no heap pieces"
            );
            let answers = core::mem::take(&mut *ANSWERS.lock().expect("nobody panicked"));
            let want = [
                0,
                i64::from(PIPE_WRITE),
                0,
                0,
                i64::from(PIPE_WRITE),
                FD_CLOEXEC,
                i64::from(PIPE_WRITE),
                0,
                i64::from(PIPE_WRITE),
            ];
            assert_eq!(answers, want, "dup2/dup3 without memory");
            stop(host)
        },
    )
}

/// Closing a low descriptor keeps its slot so restoring or reusing it via `dup2`, `dup`, `dup3`,
/// or `fcntl(F_DUPFD*)` takes zero heap pieces (as shells do around `>` and `>&-`).
#[test]
fn closed_low_descriptor_reuses_place_without_memory() {
    const F_DUPFD: u32 = 0;
    const F_GETFD: u32 = 1;
    const F_DUPFD_CLOEXEC: u32 = 1030;
    const FD_CLOEXEC: i64 = 1;
    const O_CLOEXEC: u32 = 0o2_000_000;
    const SAVED: u32 = 10;
    alone(
        "calls::closed_low_descriptor_reuses_place_without_memory",
        || {
            let mut host = boot();
            let go = DATA + 1056;
            let done = DATA + 1064;
            let steps = [
                // Save fd 1 at 10 (like dash/bash before `>` or `>&-`), then close fd 1.
                call(SYS_FCNTL, [1, F_DUPFD_CLOEXEC, SAVED]),
                call(SYS_CLOSE, [1]),
                Step::Load(go.into()),
                // Restore fd 1 via dup2, close, dup, close, dup3+O_CLOEXEC, close, F_DUPFD, and reuse 10.
                call(SYS_DUP2, [SAVED, 1]),
                call(SYS_CLOSE, [1]),
                call(SYS_DUP, [SAVED]),
                call(SYS_CLOSE, [1]),
                call(SYS_DUP3, [SAVED, 1, O_CLOEXEC]),
                call(SYS_FCNTL, [1, F_GETFD]),
                call(SYS_CLOSE, [1]),
                call(SYS_FCNTL, [SAVED, F_DUPFD, 0]),
                call(SYS_CLOSE, [SAVED]),
                call(SYS_FCNTL, [1, F_DUPFD_CLOEXEC, SAVED]),
                Step::Load(done.into()),
            ];
            let program = program(&steps, &[]);
            host.hold(go.into());
            host.hold(done.into());
            let mut slow = Slow::new(ROOM);
            launch_linux(&mut host, 1, [0, 1, 0], &program);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(host.held().len(), 1, "stopped before restoring closed fd");
            let before = host.counts()[Count::PieceOut as usize];
            host.let_go(go.into());
            slow.serve(&mut host, |_, _| ());
            assert_eq!(host.held().len(), 1, "stopped after reusing closed fds");
            let after = host.counts()[Count::PieceOut as usize];
            host.let_go(done.into());
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(1, ENDED)));
            assert_eq!(
                after, before,
                "reusing a closed low descriptor must take no heap pieces"
            );
            let answers = core::mem::take(&mut *ANSWERS.lock().expect("nobody panicked"));
            let want = [
                i64::from(SAVED),
                0,
                1,
                0,
                1,
                0,
                1,
                FD_CLOEXEC,
                0,
                1,
                0,
                i64::from(SAVED),
            ];
            assert_eq!(answers, want, "reusing closed low descriptors");
            stop(host)
        },
    )
}

/// Small `writev` and `readv` lists (up to `FAST_PIECES = 8`, as musl and Alpine's `sh` use for
/// output) stay on the kernel stack and take zero heap pieces; longer lists fall back to the heap.
#[test]
fn small_writev_and_readv_need_no_memory() {
    const PIPE_READ: u32 = 3;
    const PIPE_WRITE: u32 = 4;
    alone("calls::small_writev_and_readv_need_no_memory", || {
        let mut host = boot();
        let piece = |base: u32, len: u64| Iovec {
            base: Word::from(u64::from(base)),
            len: Word::from(len),
        };
        let ends = DATA + 1024;
        let payload_at = DATA + 1056;
        let read_buf = DATA + 1100;
        let go = DATA + 1200;
        let done = DATA + 1208;
        let mut data = vec![0u8; PAGE];
        let payload = b"0123456789abcdef";
        data[1056..1056 + payload.len()].copy_from_slice(payload);
        // 9 single-byte pieces for writev (tests 0, 2, 8 on stack, and 9 on heap).
        let write_iovs_at = DATA;
        let write_iovs: [Iovec; 9] = core::array::from_fn(|i| piece(payload_at + i as u32, 1));
        let write_bytes = bytes_of(&write_iovs);
        data[..write_bytes.len()].copy_from_slice(write_bytes);
        // 8 single-byte pieces for readv (tests 2 and 8 on stack).
        let read_iovs_at = DATA + 256;
        let read_iovs: [Iovec; 8] = core::array::from_fn(|i| piece(read_buf + i as u32, 1));
        let read_bytes = bytes_of(&read_iovs);
        data[256..256 + read_bytes.len()].copy_from_slice(read_bytes);

        let steps = [
            call(SYS_PIPE, [ends]),
            // Pre-fill the pipe before measuring so readv reads existing bytes without allocating.
            call(SYS_WRITE, [PIPE_WRITE, payload_at, 10]),
            Step::Load(go.into()),
            call(SYS_WRITEV, [1, write_iovs_at, 0]),
            call(SYS_WRITEV, [1, write_iovs_at, 2]),
            call(SYS_WRITEV, [1, write_iovs_at, 8]),
            call(SYS_READV, [PIPE_READ, read_iovs_at, 2]),
            call(SYS_READV, [PIPE_READ, read_iovs_at, 8]),
            Step::Load(done.into()),
            // 9 pieces (> FAST_PIECES) still works via the heap fallback.
            call(SYS_WRITEV, [1, write_iovs_at, 9]),
        ];
        let program = program(&steps, &data);
        host.hold(go.into());
        host.hold(done.into());
        let mut slow = Slow::new(ROOM);
        launch_linux(&mut host, 1, [0, 1, 0], &program);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held().len(), 1, "stopped before small writev/readv");
        let before = host.counts()[Count::PieceOut as usize];
        host.let_go(go.into());
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held().len(), 1, "stopped after small writev/readv");
        let after = host.counts()[Count::PieceOut as usize];
        host.let_go(done.into());
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, ENDED)));
        assert_eq!(
            after, before,
            "small writev and readv must take no heap pieces"
        );
        let answers = core::mem::take(&mut *ANSWERS.lock().expect("nobody panicked"));
        assert_eq!(
            answers,
            [0, 10, 0, 2, 8, 2, 8, 9],
            "small and large writev/readv"
        );
        assert_eq!(
            slow.closed,
            [b"0101234567012345678".to_vec()],
            "writev output bytes"
        );
        stop(host)
    })
}

/// `times(2)` accepts NULL, rejects an unmapped pointer with EFAULT, and reports both own and reaped-child CPU ticks.
#[test]
fn times_reports_own_and_child_ticks() {
    alone("calls::times_reports_own_and_child_ticks", || {
        let mut host = boot_on(1);
        let before_at = DATA;
        let after_at = DATA + 32;
        let hold = DATA + 64;
        let parent_hold = DATA + 72;
        // First the parent stops at `parent_hold` where we advance the clock by 50 ms (its own CPU
        // time). After fork, the child's wait4(-1) returns ECHILD at once, so it reaches `hold`
        // first where we advance the clock by 50 ms; after the child exits, the parent wakes from
        // wait4(-1), passes `hold`, calls times(after_at), and writes its 64 bytes behind the child's.
        let steps = [
            call(SYS_TIMES, [0]),
            call(SYS_TIMES, [1]),
            call(SYS_TIMES, [before_at]),
            Step::Load(parent_hold.into()),
            call(SYS_FORK, []),
            call(SYS_WAIT4, [u32::MAX, 0, 0, 0]),
            Step::Load(hold.into()),
            call(SYS_TIMES, [after_at]),
            call(SYS_WRITE, [1, before_at, 64]),
            call(SYS_EXIT_GROUP, [0]),
        ];
        let program = program(&steps, &[0u8; 96]);
        host.stop_the_clock();
        host.hold(parent_hold.into());
        host.hold(hold.into());
        let mut slow = Slow::new(ROOM);
        launch_linux(&mut host, 1, [0, 1, 0], &program);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held().len(), 1, "parent stopped at parent_hold");
        host.time_passes(carrick_wire::Ticks(FakeCpu::HZ / 20)); // 50 ms = 5 ticks
        host.let_go(parent_hold.into());
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held().len(), 1, "child stopped at hold point");
        host.time_passes(carrick_wire::Ticks(FakeCpu::HZ / 10)); // 100 ms = 10 ticks
        host.let_go(hold.into());
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, ENDED)));

        let answers = core::mem::take(&mut *ANSWERS.lock().expect("nobody panicked"));
        assert!(answers[0] >= 0, "times(NULL) succeeds: {answers:?}");
        assert_eq!(
            answers[1],
            Answer::from(Errno::EFAULT).register().cast_signed(),
            "times(bad) returns EFAULT: {answers:?}"
        );
        assert!(answers[2] >= 0, "times(before) succeeds: {answers:?}");

        use core::time::Duration;
        let bytes = &slow.closed[0];
        let mut cursor = carrick_wire::Cursor::starting(bytes, 0).expect("valid cursor");
        let [_, _, before, after] = cursor
            .take::<[carrick_linux_abi::Tms; 4]>()
            .expect("child 2 Tms records + parent 2 Tms records");
        assert!(cursor.is_empty(), "exact 4 Tms records");
        assert_eq!(
            before,
            carrick_linux_abi::Tms::from(carrick_linux_abi::TmsValues {
                program: Duration::ZERO,
                kernel: Duration::ZERO,
                child_program: Duration::ZERO,
                child_kernel: Duration::ZERO,
            }),
            "before burning time or reaping: all four counts are zero"
        );
        assert_eq!(
            after,
            carrick_linux_abi::Tms::from(carrick_linux_abi::TmsValues {
                program: Duration::from_millis(50),
                kernel: Duration::ZERO,
                child_program: Duration::from_millis(100),
                child_kernel: Duration::ZERO,
            }),
            "after reaping: own time 50 ms, reaped child time 100 ms"
        );
        stop(host)
    })
}

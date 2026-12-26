//! Whole programs on the fake CPU, for what depends on the host's taking nothing for a while, or on what it hears first. Each
//! call's other answers are compared with real Linux: `descriptors` and `tests/linux.rs` in `carrick-ladder`.
extern crate std;

use crate::{
    Arg, Base, Begins, FrameInputs, Linux, LinuxRegs, RestoreVectors, SigreturnFailed,
    SigreturnRead, SigreturnReady, SigreturnStage, SigreturnStep,
};
use carrick_arch::{Arch, Gpa, UserVa};
use carrick_elf::*;
use carrick_kernel::*;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, FakeExtra, FakeRegs, Host, Step},
    hosted::{
        ROOM, Slow, boot_with, code, launch_as, launch_in, linux_files, only_one_is_at, refused,
        stop,
    },
};
use carrick_linux_abi::{
    Answer, Call, ChildStack, ChosenStack, CpuCan, Errno, Feature, Features, File, FrameBuf,
    FramePlaces, FrameView, Iovec, LINUX, RegVal, SegmentBase, Word, X86_64, frame, x86_64::*,
};
use carrick_mem::{Ref, Sys};
use carrick_sync::{At, Top};
use carrick_wire::{
    Count, End, HostError, How, News, PersonalityName, Request, StartError, Writer, bytes_of,
    low_half,
};
use core::{
    ffi::CStr,
    ops::Range,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};
use std::{sync::Mutex, vec, vec::Vec};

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
    const MACHINE: Machine = Machine::X86_64;
    const PLATFORM: &'static CStr = c"fake";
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
            SYS_STATX => [half(one), one >> 32, half(two), two >> 32, n >> 32, 0],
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
    fn moves_to(&mut self, _: ChildStack) -> Result<(), Errno> {
        unreachable!("no program here forks")
    }
    /// It has no segments.
    fn base(_: &mut FakeExtra, _: SegmentBase) -> Option<Base<'_>> {
        None
    }
    fn sp(&self) -> Word {
        Word::from(self.sp)
    }
    fn frame_below(chosen: ChosenStack) -> Option<FramePlaces> {
        frame::x86_64::frame_below(chosen)
    }
    fn write_frame(&self, extra: &FakeExtra, inputs: &FrameInputs<'_>, into: FrameBuf<'_>) -> bool {
        let mut xsave = carrick_wire::x86::XSave {
            xstate_bv: 7,
            ..carrick_wire::x86::XSave::default()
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
    fn sigreturn_validate(
        stage: SigreturnStage,
        room: FrameView<'_>,
    ) -> Result<SigreturnStep, SigreturnFailed> {
        <carrick_cpu_x86::Regs as LinuxRegs>::sigreturn_validate(stage, room)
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
        let mut xsave = carrick_wire::x86::XSave::default();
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
    assert!(N < 5 || n == SYS_STATX, "only `statx` has a fifth here");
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

const CODE: u32 = 0x40_0000;
/// The program can write here.
pub(crate) const DATA: u32 = 0x50_0000;
pub(crate) const PAGE: usize = 4096;
/// A launch of one program: these steps, with a page of data.
pub(crate) fn program(steps: &[Step], data: &[u8]) -> Vec<u8> {
    program_with(Features::default(), steps, data)
}
fn program_with(features: Features, steps: &[Step], data: &[u8]) -> Vec<u8> {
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
    let segment = |at: u32, flags, offset, len: usize, in_memory: usize| Segment {
        kind: SegmentKind::LOAD,
        flags: SegmentFlags(flags),
        offset: FileOffset(offset),
        address: Address(at.into()),
        physical: Address(at.into()),
        file_len: len as u64,
        memory_len: in_memory as u64,
        align: PAGE as u64,
    };
    let header = FileHeader {
        ident: Ident::ELF64,
        kind: FileKind::FIXED,
        machine: Machine::X86_64,
        version: 1,
        entry: Address(CODE.into()),
        segments: FileOffset(size_of::<FileHeader>() as u64),
        sections: FileOffset(0),
        flags: 0,
        own_len: size_of::<FileHeader>() as u16,
        segment_len: size_of::<Segment>() as u16,
        segment_count: 2,
        section_len: 0,
        section_count: 0,
        section_names: 0,
    };
    let mut file = vec![0; 2 * PAGE + data.len().next_multiple_of(PAGE)];
    let mut to = Writer::new(&mut file);
    to.put(&header).unwrap();
    let segments = [
        segment(CODE, 5, PAGE as u64, code.len(), PAGE),
        segment(DATA, 6, 2 * PAGE as u64, data.len(), in_memory),
    ];
    to.put(&segments).unwrap();
    file[PAGE..][..code.len()].copy_from_slice(&code);
    file[2 * PAGE..][..data.len()].copy_from_slice(data);
    file
}
fn boot() -> Host {
    boot_on(2)
}
pub(crate) fn boot_on(cpus: u32) -> Host {
    boot_with(cpus, 64 << 20, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            let (linux, last) = (Linux::default(), Mutex::new(None));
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
impl<S: Sys> Personality<S> for Watched<S>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    fn name(&self) -> PersonalityName {
        LINUX
    }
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
fn runs(host: &mut Host, job: u32, payload: &[u8]) -> (Vec<u8>, Vec<i64>) {
    runs_in(host, None, job, payload)
}
/// The same with an image that is mapped.
pub(crate) fn runs_in(
    host: &mut Host,
    image: Option<&Range<Gpa>>,
    job: u32,
    payload: &[u8],
) -> (Vec<u8>, Vec<i64>) {
    let mut slow = Slow::new(ROOM);
    launch_in(host, LINUX, image, job, [0, 1, 0], payload);
    // The host hasn't opened it yet, so it gets no bytes.
    let open = slow.keep_the_open(host);
    slow.serve(host, |_, _| ());
    slow.take(host, open);
    slow.serve(host, |_, _| ());
    assert_eq!(slow.news.last(), Some(&(job, ENDED)));
    let answers = core::mem::take(&mut *ANSWERS.lock().unwrap());
    (slow.closed.remove(0), answers)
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
        launch_as(&mut host, LINUX, 1, [0, 1, 0], &payload);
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
            launch_as(&mut host, LINUX, job, [0, 1, 0], &program(&steps, b"x"));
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
    let here = u64::from(DATA);
    let there = here + 1024;
    let close_none = call(SYS_CLOSE, [9]);
    host.hold(here);
    let first = program(&[Step::Load(here), close_none], &[]);
    launch_as(&mut host, LINUX, 1, [0, 1, 0], &first);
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
        launch_as(&mut host, LINUX, 2, [0; 3], &busy);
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
        // It wants to read from descriptor 1, and that is never ready. Then 5 seconds.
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
            call(SYS_POLL, [list, 0, 5]),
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
        stop(host)
    })
}

/// They answer what Linux says of an operation that it doesn't know. But Linux knows some of them, or will some day, and those the
/// kernel counts.
#[test]
fn another_operation_of_prctl_is_counted() {
    alone("calls::another_operation_of_prctl_is_counted", || {
        let mut host = boot();
        const NAME: u32 = 15;
        const SECCOMP: u32 = 21;
        const DROP: u32 = 24;
        const SET_VMA: u32 = 0x5356_4d41;
        let linux_knows = [NAME, SECCOMP, DROP, SET_VMA, 999];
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

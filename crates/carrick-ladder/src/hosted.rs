//! What the tests of a whole kernel on the fake CPU share: how it boots, what the toy's programs are there, and a
//! host that does as it's told.
use crate::{
    fake_cpu::{Asked, FakeCpu, FakeExtra, FakeRegs, HAS_NO_POCKETS, Host, Setup, Step},
    run::{InRoot, packed},
    toy::{EXIT, START_BESIDE, TOY, Toy, ToyRegs, WRITE_LINE},
};
use carrick_arch::{Arch, CpuId, Ticks, UserVa};
use carrick_cpu_x86::Regs;
use carrick_elf::*;
use carrick_guest_linux::{
    Arg, Base, Begins, FrameInputs, Linux, LinuxRegs, Mistake, RestoreVectors, SigreturnFailed,
    SigreturnRead, SigreturnReady, SigreturnStage, SigreturnStep, StoppedInACall,
};
use carrick_kernel::{
    AllIdle, Cx, Exiting, Finding, Kinds, Launch, Named, Personality, Real, Roles, ThreadRole,
    Trouble, drain_here, run,
};
use carrick_linux::Packer;
use carrick_linux_abi::{
    Answer, Call, ChildStack, ChosenStack, CpuCan, Errno, Feature, Features, First, FrameBuf,
    FramePlaces, FrameView, LINUX, LastFault, MountList, Payload, RegVal, RootIs, SegmentBase,
    Word, X86_64, frame,
};
use carrick_mem::{Array, Bytes, Counted, Pool, Pooled, Ref, Sys, TakeError, as_dyn};
use carrick_sync::{Alerts, At, Drain, Ended, Gate, ObjectL, State, Top, Until};
use carrick_wire::{
    BootRecord, Command, Count, End, Gpa, HostError, How, JobId, MOST_BYTES, News, Offer,
    PersonalityName, Reply, Request, StartError, StreamId, ThreadsWord, Verb, bytes_of, index,
    wrong,
    x86::{MxcsrBits, XSave},
};
use std::{
    collections::{BTreeMap, VecDeque},
    ffi::CStr,
    io::{Read, Seek, Write},
    mem,
    ops::Range,
};

pub const PAGE: usize = 4096;
/// Where the toy puts a program. The rest of that page is zeros.
pub const CODE: u64 = 0x1_0000;
/// Three places in those zeros, where a test can hold whoever comes there.
pub const HERE: u64 = CODE + 1024;
pub const THERE: u64 = CODE + 2048;
pub const WAIT: u64 = CODE + 3072;
pub const EXITED: News = News::Ended(End {
    how: How::Exited,
    code: 0,
});
pub const KILLED: News = News::Ended(End {
    how: How::Killed,
    code: 0,
});
pub const DONE: Reply = Reply {
    count: 0,
    error: None,
};
pub fn refused(why: HostError) -> Reply {
    Reply {
        count: 0,
        error: Some(why),
    }
}
pub fn took(bytes: usize) -> Reply {
    Reply {
        count: bytes as u64,
        error: None,
    }
}

/// The fake CPU's programs make Linux's calls as on x86-64. A step has room for two arguments. The upper half of the first
/// one is the third, and that of the second one is the fourth: see [`with_a_third`] and [`with_a_fourth`]. A fifth one is above the
/// number: [`with_a_fifth`].
impl LinuxRegs for FakeRegs {
    type Cpu = X86_64;
    type Extra = FakeExtra;
    type CanLoad = MxcsrBits;
    const MACHINE: Machine = Regs::MACHINE;
    const PLATFORM: &'static CStr = Regs::PLATFORM;
    const STOPPED_IN_A_CALL: StoppedInACall = Regs::STOPPED_IN_A_CALL;
    /// Nothing that Linux has a name for.
    fn can() -> CpuCan {
        CpuCan {
            first: Some(Word::ZERO),
            second: None,
        }
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "it is how these registers answer the door's one question"
    )]
    fn call(&self) -> (Call, [Arg; 6]) {
        LinuxRegs::call(&as_on_x86(self))
    }
    fn number(&self) -> u32 {
        as_on_x86(self).number()
    }
    fn feature(&self) -> Option<Feature> {
        as_on_x86(self).feature()
    }
    fn answer(&mut self, a: Answer) {
        self.call[0] = a.register()
    }
    fn again(&mut self) {
        self.pc = self.pc.wrapping_sub(Step::LEN)
    }
    fn moves_to(&mut self, stack: ChildStack) {
        if let Some(top) = stack.top() {
            self.sp = top
        }
    }
    fn sp(&self) -> Word {
        Word::from(self.sp)
    }
    fn goes_on_at(&mut self, at: UserVa) {
        self.pc = at.get()
    }
    /// It has no segments.
    fn base(_: &mut FakeExtra, _: SegmentBase) -> Option<Base<'_>> {
        None
    }
    /// All that it has beside its registers is one number, so that is a thread pointer too.
    fn thread_pointer(extra: &mut FakeExtra, to: Arg) -> Result<(), Errno> {
        extra.0 = to.address().ok_or(Errno::EPERM)?.get();
        Ok(())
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
        <Regs as LinuxRegs>::sigreturn_validate(stage, room, bits)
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
/// The first argument of a Linux call that has three. Neither of the two may need more than 32 bits.
pub const fn with_a_third(first: u32, third: u32) -> u64 {
    (third as u64) << 32 | first as u64
}
/// The same for the second argument of one that has four.
pub const fn with_a_fourth(second: u32, fourth: u32) -> u64 {
    with_a_third(second, fourth)
}
/// The number of one that has five. This one may need 30 bits, because a step says with its two highest what it is.
pub const fn with_a_fifth(number: u64, fifth: u32) -> u64 {
    assert!(number >> 30 == 0 && fifth >> 30 == 0, "it has no room");
    (fifth as u64) << 32 | number
}
/// Bit 31 of `call[0]`: both arguments of the step are full 64-bit registers (`rdi`, `rsi`), with no third or fourth.
const FAR_TWO: u64 = 1 << 31;
/// Bit 30 of `call[0]`: bits 32..62 of `call[0]` hold the upper 30 bits of the third argument (`rdx`), and `r8` is 0.
const FAR_THIRD: u64 = 1 << 30;
/// Both bits set: 32-bit `first`..`fourth`, `r8 = 0`, and bits 32..62 of `call[0]` hold `r9`. If they are 0, `r9` has all its 32 bits (for
/// `FUTEX_WAIT_BITSET` with all bits).
const ALL_SIXTH: u64 = FAR_TWO | FAR_THIRD;
const CALL_NUMBER: u64 = (1 << 30) - 1;
/// A call with `r9 = u32::MAX` and `r8 = 0`, and 32-bit first four arguments.
pub const fn with_all_sixth(number: u64) -> u64 {
    assert!(number <= CALL_NUMBER, "it has no room");
    ALL_SIXTH | number
}
/// The same with another sixth argument, which isn't 0 and may need 30 bits.
///
/// Bare: a call's number and its argument, as a program has them.
pub const fn with_a_sixth(number: u64, sixth: u32) -> u64 {
    assert!(sixth != 0 && sixth >> 30 == 0, "it has no room");
    with_all_sixth(number) | (sixth as u64) << 32
}
/// A call with full 64-bit first and second arguments (such as `gettimeofday` or `clock_getres` near `UserVa::END`).
pub const fn with_far_args(number: u64, first: u64, second: u64) -> [u64; 3] {
    assert!(number <= CALL_NUMBER, "it has no room");
    [FAR_TWO | number, first, second]
}
/// A call whose third argument is a 62-bit address (such as `waitid` near `UserVa::END`), with 32-bit `first`, `second` and `fourth`.
pub const fn with_a_far_third(
    number: u64,
    first: u32,
    second: u32,
    third: u64,
    fourth: u32,
) -> [u64; 3] {
    assert!(number <= CALL_NUMBER && third >> 62 == 0, "it has no room");
    [
        FAR_THIRD | ((third >> 32) << 32) | number,
        with_a_third(first, third as u32),
        with_a_fourth(second, fourth),
    ]
}
fn as_on_x86(regs: &FakeRegs) -> Regs {
    let [number, first, second] = regs.call;
    let low = u64::from(u32::MAX);
    if number & ALL_SIXTH == ALL_SIXTH {
        return Regs {
            rax: number & CALL_NUMBER,
            rdi: first & low,
            rsi: second & low,
            rdx: first >> 32,
            r10: second >> 32,
            r9: if number >> 32 == 0 { low } else { number >> 32 },
            ..Regs::default()
        };
    }
    if number & FAR_TWO != 0 {
        return Regs {
            rax: number & CALL_NUMBER,
            rdi: first,
            rsi: second,
            ..Regs::default()
        };
    }
    if number & FAR_THIRD != 0 {
        return Regs {
            rax: number & CALL_NUMBER,
            rdi: first & low,
            rsi: second & low,
            rdx: ((number >> 32) << 32) | (first >> 32),
            r10: second >> 32,
            ..Regs::default()
        };
    }
    Regs {
        rax: number & low,
        rdi: first & low,
        rsi: second & low,
        rdx: first >> 32,
        r10: second >> 32,
        r8: number >> 32,
        ..Regs::default()
    }
}

/// A part of a Linux program.
pub struct Part<'a> {
    pub at: u64,
    /// What the program may do there, besides reading.
    pub may: SegmentFlags,
    pub bytes: &'a [u8],
    /// At least as many. The rest are zeros, and the loader never comes there.
    pub len: usize,
}
/// What Linux is launched with, for a program of these parts that begins at `entry`.
pub fn linux_program(features: Features, parts: &[Part<'_>], entry: u64) -> LinuxLaunch {
    linux_files(features, &[File::unnamed(&linux_file(parts, entry))])
}
/// A file in the image of a launch.
#[derive(Clone, Copy)]
pub struct File<'a> {
    pub path: &'a CStr,
    /// May it be run? If not, `execve` says EACCES.
    pub runs: bool,
    pub bytes: &'a [u8],
}
impl<'a> File<'a> {
    /// A program, somewhere where nobody looks: every image has a `/tmp`, so no other folder gets another name.
    pub fn unnamed(bytes: &'a [u8]) -> File<'a> {
        File {
            path: c"/tmp/it",
            runs: true,
            bytes,
        }
    }
    fn in_root(&self) -> InRoot {
        let path = self.path.to_str().expect("our own path");
        InRoot {
            name: path.strip_prefix('/').expect("an absolute path").into(),
            runs: self.runs,
            bytes: self.bytes.into(),
        }
    }
}
/// What Linux is launched with.
#[derive(Clone)]
pub struct LinuxLaunch {
    pub payload: Vec<u8>,
    /// These have to be in its image. The first one is the program.
    pub files: Vec<InRoot>,
}
/// What Linux is launched with, for the first of these. That one can run them all.
pub fn linux_files(features: Features, files: &[File<'_>]) -> LinuxLaunch {
    linux_told(features, files, &[])
}
/// The same with an environment.
pub fn linux_told(features: Features, files: &[File<'_>], env: &[&CStr]) -> LinuxLaunch {
    LinuxLaunch {
        payload: told(features, files.first().expect("a program").path, env),
        files: files.iter().map(File::in_root).collect(),
    }
}
/// What Linux is launched with, for a program that is in the image anyway, or isn't.
pub fn linux_path(path: &CStr) -> LinuxLaunch {
    LinuxLaunch {
        payload: told(Features::default(), path, &[]),
        files: Vec::new(),
    }
}
fn told(features: Features, path: &CStr, env: &[&CStr]) -> Vec<u8> {
    let first = First {
        path,
        folder: c"/",
        features,
        root: RootIs::ReadOnly,
        mounts: MountList::default(),
    };
    linux_first(&first, &[c"it"], env, &[]).payload
}
/// What Linux is launched with, all of it.
pub fn linux_first(
    first: &First<'_>,
    args: &[&CStr],
    env: &[&CStr],
    files: &[File<'_>],
) -> LinuxLaunch {
    let len = Payload::len(first, args, env).expect("not too much");
    let mut payload = vec![0; len];
    Payload::write(first, args, env, &mut payload).expect("room");
    LinuxLaunch {
        payload,
        files: files.iter().map(File::in_root).collect(),
    }
}
/// Maps an image in which every file that is `len` bytes long has its bytes somewhere outside.
pub fn damaged(host: &mut Host, image: Packer<'_>, what: &LinuxLaunch, len: u64) -> Range<Gpa> {
    let image = packed(image, what.files.clone());
    let mut bytes = Vec::new();
    let mut file = image.file();
    file.rewind().expect("our own file");
    file.read_to_end(&mut bytes).expect("our own file");
    // A file's record says how long it is, and right behind that where its bytes are.
    let (len, outside) = (bytes_of(&len).to_vec(), u64::MAX / 2);
    let mut found = 0;
    for at in (0..bytes.len() - 2 * len.len()).step_by(len.len()) {
        if bytes[at..].starts_with(&len) {
            bytes[at + len.len()..][..len.len()].copy_from_slice(bytes_of(&outside));
            found += 1
        }
    }
    assert!(found > 0, "no file is so long");
    // Nothing else has this file, and nobody has mapped it yet.
    file.rewind().expect("our own file");
    file.write_all(&bytes).expect("room for as much as before");
    host.map_image(file)
}
/// With an image that has only what it needs.
pub fn launch_linux(host: &mut Host, job: u32, stdio: [u32; 3], what: &LinuxLaunch) {
    launch_linux_in(host, Packer::new(), job, stdio, what)
}
/// With an image that has all of this too.
pub fn launch_linux_in(
    host: &mut Host,
    image: Packer<'_>,
    job: u32,
    stdio: [u32; 3],
    what: &LinuxLaunch,
) {
    let image = packed(image, what.files.clone());
    let there = host.map_image(image.file());
    launch_in(host, LINUX, Some(&there), job, stdio, &what.payload)
}
/// A Linux program's file.
pub fn linux_file(parts: &[Part<'_>], entry: u64) -> Vec<u8> {
    let header = FileHeader {
        ident: Ident::ELF64,
        kind: FileKind::FIXED,
        machine: Machine::X86_64,
        version: 1,
        entry: Address(entry),
        segments: FileOffset(size_of::<FileHeader>() as u64),
        sections: FileOffset(0),
        flags: 0,
        own_len: size_of::<FileHeader>() as u16,
        segment_len: size_of::<Segment>() as u16,
        segment_count: parts.len() as u16,
        section_len: 0,
        section_count: 0,
        section_names: 0,
    };
    let mut file = bytes_of(&header).to_vec();
    let mut offset = PAGE;
    for part in parts {
        file.extend(bytes_of(&Segment {
            kind: SegmentKind::LOAD,
            flags: SegmentFlags(SegmentFlags::READ.0 | part.may.0),
            offset: FileOffset(offset as u64),
            address: Address(part.at),
            physical: Address(part.at),
            file_len: part.bytes.len() as u64,
            memory_len: part.len as u64,
            align: PAGE as u64,
        }));
        offset += part.bytes.len().next_multiple_of(PAGE)
    }
    for part in parts {
        file.resize(file.len().next_multiple_of(PAGE), 0);
        file.extend(part.bytes)
    }
    file
}

/// What a host answers that does as it's told.
pub fn right(host: &Host, asked: &Asked) -> Reply {
    if let Request::Send { .. } = asked.request {
        took(host.waiting(asked, 0).len())
    } else {
        DONE
    }
}

pub fn boot(cpus: u32) -> Host {
    boot_with(cpus, 64 << 20, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| kinds.add(at, Toy::new(|| ())))
    })
}
/// A kernel that has other personalities, or less memory.
///
/// Its own threads sleep by now. If one of them still ran, it would be luck which CPU is free for a test's first program.
pub fn boot_with(cpus: u32, ram: u64, main: fn(&'static BootRecord, CpuId) -> !) -> Host {
    let setup = Setup {
        cpus,
        ram,
        drain: |_| unreachable!("the kernel has its own"),
    };
    let host = Host::boot(setup, main);
    host.waits_until_it_rests();
    host
}
/// The same, and no CPU keeps free memory for itself. That's for a test in which somebody takes all the memory while a CPU is
/// [held](Host::hold): that one hears of no wake, so it could never give back what it has.
pub fn boot_without_pockets(
    cpus: u32,
    ram: u64,
    main: fn(&'static BootRecord, CpuId) -> !,
) -> Host {
    HAS_NO_POCKETS.store(true, core::sync::atomic::Ordering::Relaxed);
    boot_with(cpus, ram, main)
}
/// With Linux as its only personality.
pub fn boot_linux(cpus: u32) -> Host {
    boot_with(cpus, 64 << 20, |record, cpu| {
        run::<FakeCpu>(record, cpu, Kinds::link::<Linux<_>>)
    })
}
/// A machine that has run for long may have few free frames side by side. In this one there are never more than `RUN`,
/// which is a power of two, because nobody ever gets the next `RUN` of them. So a stream has as many pages. The only
/// longer run is where the list of all frames was: 1 MiB. The control thread needs all of that in one piece, before it
/// asks for a command.
pub fn in_pieces<const RAM: usize, const RUN: usize>(cpus: u32) -> Host {
    type S = Real<FakeCpu>;
    fn all_in_pieces<const RAM: usize, const RUN: usize>(
        kinds: &mut Kinds<S>,
        at: &mut At<'_, Top>,
    ) -> Result<(), TakeError> {
        let frames = &S::memory().frames;
        let mut all = Array::<_, S>::new();
        all.reserve(at, index(MOST_BYTES.into()) / size_of::<Counted<S>>())?;
        while let Ok(frame) = frames.take(at) {
            all.push(frame).ok().expect("no more than there are")
        }
        while let Some(frame) = all.pop() {
            if (frame.frame().0 as usize / RUN).is_multiple_of(2) {
                mem::forget(frame);
                // In the end the host wants all that are out to have come back, and these never do.
                S::count(Count::FrameBack)
            }
        }
        // The list too, or it goes back when this CPU drains next, and another one may have begun by then.
        drop(all);
        drain_here::<S>(&mut at.lend());
        kinds.add(at, Toy::new(|| ()))
    }
    boot_with(cpus, RAM as u64, |record, cpu| {
        run::<FakeCpu>(record, cpu, all_in_pieces::<RAM, RUN>)
    })
}
/// Which CPU is held there.
pub fn only_one_is_at(host: &Host, at: u64) -> CpuId {
    match host.held()[..] {
        [(cpu, there)] if there == at => cpu,
        ref held => panic!("one CPU should be at {at:#x}, and nobody anywhere else: {held:x?}"),
    }
}
pub fn write(at: u64, len: usize) -> Step {
    Step::Call([WRITE_LINE, at, len as u64])
}
/// How much a stream holds, unless the memory is in pieces. As much as a pipe of Linux does: pipe(7).
pub const ROOM: usize = 16 * PAGE;
/// Writes two pages more than that. So the program waits until the host has taken some.
pub fn fill() -> [Step; 2] {
    let more = (ROOM / PAGE + 1) as u64;
    [
        write(CODE, PAGE),
        Step::Repeat {
            back: 1,
            times: more,
        },
    ]
}
pub const LEAVE: Step = Step::Call([EXIT, 0, 0]);
pub fn code(steps: &[Step]) -> Vec<u8> {
    let words = steps.iter().map(|step| step.words());
    words.flat_map(|words| bytes_of(&words).to_vec()).collect()
}
/// Where a program of [`linux_payload`] has memory that it may write to.
pub const MEMORY: u64 = CODE + PAGE as u64;
/// What Linux is launched with, for a program of these steps. It has `memory` bytes at [`MEMORY`], all zeros.
pub fn linux_payload(features: Features, steps: &[Step], memory: usize) -> LinuxLaunch {
    let code = code(steps);
    let own = Part {
        at: CODE,
        may: SegmentFlags::EXECUTE,
        bytes: &code,
        len: code.len(),
    };
    let zeros = Part {
        at: MEMORY,
        may: SegmentFlags::WRITE,
        bytes: &[],
        len: memory,
    };
    let parts = if memory > 0 {
        &[own, zeros][..]
    } else {
        &[own]
    };
    linux_program(features, parts, CODE)
}
/// The page that a program finds itself in.
pub fn page(code: &[u8]) -> Vec<u8> {
    let mut page = code.to_vec();
    page.resize(PAGE, 0);
    page
}
/// The numbers of its offers for standard input, output and error. 0 is none.
pub fn launch(host: &mut Host, job: u32, stdio: [u32; 3], code: &[u8]) {
    launch_as(host, TOY, job, stdio, code)
}
/// For another personality than the toy's.
pub fn launch_as(
    host: &mut Host,
    personality: PersonalityName,
    job: u32,
    stdio: [u32; 3],
    code: &[u8],
) {
    launch_in(host, personality, None, job, stdio, code)
}
/// With an image that is [mapped](Host::map_image).
pub fn launch_in(
    host: &mut Host,
    personality: PersonalityName,
    image: Option<&Range<Gpa>>,
    job: u32,
    stdio: [u32; 3],
    code: &[u8],
) {
    let command = Command {
        personality,
        stdio: stdio.map(Offer),
        payload: code.len() as u32,
        image: image.map_or(0, |image| image.start.0),
        image_len: image.map_or(0, |image| image.end.0 - image.start.0),
        ..short(Verb::Launch, job)
    };
    let wanted = host.command(&command, code);
    assert!(wanted, "{NOT_WANTED}")
}
pub fn kill(host: &mut Host, job: u32) {
    tell(host, Verb::Kill, job)
}
/// See [`Host::command_without_interrupt`].
pub fn kill_without_interrupt(host: &mut Host, job: u32) {
    let wanted = host.command_without_interrupt(&short(Verb::Kill, job));
    assert!(wanted, "{NOT_WANTED}")
}
/// The kernel may still have programs, and then they send more.
pub fn stop_beside(host: &mut Host) {
    tell(host, Verb::Stop, 0)
}
/// When no program is there any more. The kernel says itself whether every slot and every stream's number is
/// back.
pub fn stop(mut host: Host) {
    stop_beside(&mut host);
    host.wait_for_the_end()
}
fn tell(host: &mut Host, verb: Verb, job: u32) {
    let wanted = host.command(&short(verb, job), &[]);
    assert!(wanted, "{NOT_WANTED}")
}
const NOT_WANTED: &str = "the kernel sleeps, and wants no command";
/// It has nothing but a verb and a job.
pub fn short(verb: Verb, job: u32) -> Command {
    Command {
        verb: verb as u32,
        job: JobId(job),
        personality: PersonalityName::of(b""),
        stdio: [Offer::NONE; 3],
        payload: 0,
        image: 0,
        image_len: 0,
        most_threads: ThreadsWord::NO_LIMIT,
        _spare: 0,
    }
}

/// Bytes in each writer's line. A stream's size is no multiple of it, so some lines go on where the ring begins.
pub const LINE: usize = 24;
/// What a writer writes again and again. The first writer's bytes are small numbers, and the second one's are big.
pub fn line(first: u8) -> Vec<u8> {
    (first..first + LINE as u8).collect()
}
pub const FIRST: u8 = 1;
pub const SECOND: u8 = 200;
/// A program that writes its line so many times. If `child` isn't 0, it has a child that writes the other line so
/// many times, into the same stream. It comes to `WAIT` first, and to `OWN_LINE` with its first line.
pub fn writers(times: u64, child: u64) -> Vec<u8> {
    writers_to([WRITE_LINE; 2], times, child)
}
/// The same, and each has its own call to write with.
pub fn writers_to(calls: [u64; 2], times: u64, child: u64) -> Vec<u8> {
    let writer = |call: u64, line_at: usize, line: &[u8], times: u64| {
        let back = Step::Repeat {
            back: 1,
            times: times - 1,
        };
        let write = Step::Call([call, CODE + line_at as u64, line.len() as u64]);
        code(&[write, back, LEAVE])
    };
    let steps = |n: usize| n * Step::LEN as usize;
    if child == 0 {
        return [writer(calls[0], steps(3), &line(FIRST), times), line(FIRST)].concat();
    }
    let child = writer(calls[1], steps(3), &line(SECOND), child);
    let child = [child, line(SECOND)].concat();
    let start = [START_BESIDE, CODE + steps(5) as u64, child.len() as u64];
    let own_line = steps(5) + child.len();
    assert_eq!(CODE + own_line as u64, OWN_LINE);
    let own = writer(calls[0], own_line, &line(FIRST), times);
    let first = code(&[Step::Load(WAIT), Step::Call(start)]);
    [first, own, child, line(FIRST)].concat()
}
/// Behind eight steps and the child's line. The child's own code and line are shorter than that.
pub const OWN_LINE: u64 = CODE + 8 * Step::LEN + LINE as u64;
/// What each of the two has written, in the order in which it came. And what each should have written.
pub fn sorted(all: &[u8], times: u64, child: u64) -> [(Vec<u8>, Vec<u8>); 2] {
    [(FIRST, times), (SECOND, child)].map(|(first, times)| {
        let its = |byte: &u8| (*byte >= SECOND) == (first == SECOND);
        let got = all.iter().copied().filter(its).collect();
        (got, line(first).repeat(times as usize))
    })
}
/// Nobody's bytes come in the middle of a line.
pub fn are_whole(all: &[u8]) -> bool {
    let lines = [FIRST, SECOND].map(line);
    all.chunks(LINE)
        .all(|got| lines.iter().any(|line| got == line))
}
/// A host that is as slow as one can be: it takes bytes only when the kernel sleeps, and no more than `most` at
/// a time. Before those it answers a report, also only then. There is one slot for reports, and the answer goes to the CPU that sent
/// it. So until that one has taken it, no other job can say that it's over. It answers the rest at once.
pub struct Slow {
    most: usize,
    /// What it has got from each stream that is open.
    pub open: BTreeMap<u32, Vec<u8>>,
    /// From those that are closed, in the order in which that happened.
    pub closed: Vec<Vec<u8>>,
    /// Of which job.
    pub news: Vec<(u32, News)>,
    /// What each `Recv` gets, one after the other. A stream's end comes once there is nothing left.
    pub input: VecDeque<Vec<u8>>,
    /// What it hasn't answered.
    sends: Vec<(StreamId, Asked)>,
    /// How many there ever were.
    pub sent: usize,
    /// The most that it found for one of them.
    pub longest: usize,
}
impl Slow {
    pub fn new(most: usize) -> Slow {
        Slow {
            most,
            open: BTreeMap::new(),
            closed: Vec::new(),
            news: Vec::new(),
            input: VecDeque::new(),
            sends: Vec::new(),
            sent: 0,
            longest: 0,
        }
    }
    /// Until the kernel sleeps and wants nothing more. `see` sees each request before it is answered.
    pub fn serve(&mut self, host: &mut Host, mut see: impl FnMut(&Slow, &Request)) {
        let kept = self.keep(host, |slow, request| {
            see(slow, request);
            false
        });
        assert!(kept.is_empty())
    }
    /// The same, but it doesn't answer what `keeps` says yes to.
    pub fn keep(
        &mut self,
        host: &mut Host,
        mut keeps: impl FnMut(&Slow, &Request) -> bool,
    ) -> Vec<Asked> {
        let mut kept = Vec::new();
        let mut report = None;
        loop {
            if let Some(asked) = host.next_request() {
                if keeps(self, &asked.request) {
                    kept.push(asked)
                } else if let Request::Report { job, news } = asked.request
                    && !wrong!(AReportIsAnsweredAtOnce)
                {
                    self.news.push((job.0, news));
                    report = Some(asked)
                } else {
                    self.take(host, asked)
                }
            } else if let Some(report) = report.take() {
                host.answer(report, DONE)
            } else if !self.sends.is_empty() {
                self.take_bytes(host)
            } else {
                return kept;
            }
        }
    }
    /// Until this has been said of that job. Some program may go on for ever, so nobody can wait for the kernel
    /// to sleep.
    pub fn serve_until(&mut self, host: &mut Host, job: u32, news: News) {
        while !self.news.contains(&(job, news)) {
            let asked = host.next_request();
            self.take(
                host,
                asked.expect("the kernel sleeps, and hasn't said that"),
            )
        }
    }
    /// Without an answer. Another CPU may have sent its report before that.
    pub fn keep_the_open(&mut self, host: &mut Host) -> Asked {
        loop {
            let asked = host.next_request().expect("the kernel opens the stream");
            if let Request::Open { .. } = asked.request {
                return asked;
            }
            self.take(host, asked)
        }
    }
    /// The only one that is out, once the kernel has nothing else to do. Without an answer.
    pub fn keep_the_recv(&mut self, host: &mut Host) -> Asked {
        let asks = |request: &Request| matches!(request, Request::Recv { .. });
        // If the program has ended meanwhile, that is no reason to answer it here.
        let mut all = self.keep(host, |_, request| {
            asks(request) || matches!(request, Request::Close { .. })
        });
        let requests: Vec<_> = all.iter().map(|asked| &asked.request).collect();
        assert!(
            matches!(requests[..], [only] if asks(only)),
            "how often it asks for bytes: {requests:?}"
        );
        all.remove(0)
    }
    pub fn take(&mut self, host: &mut Host, asked: Asked) {
        match asked.request {
            Request::Open { stream, .. } => {
                self.open.insert(stream.0, Vec::new());
            }
            Request::Close { stream, .. } => self.closed.extend(self.open.remove(&stream.0)),
            Request::Send { stream, .. } => {
                self.sent += 1;
                return self.sends.push((stream, asked));
            }
            Request::Report { job, news } => self.news.push((job.0, news)),
            Request::Recv { stream, .. } if host.is_closing(stream) => {
                return host.answer(asked, refused(HostError::Closed));
            }
            Request::Recv { room, .. } => {
                let mut some = self.input.pop_front().unwrap_or_default();
                let rest = some.split_off(some.len().min(room as usize));
                if !rest.is_empty() {
                    self.input.push_front(rest)
                }
                return host.brings(asked, &some);
            }
            Request::NextCommand { .. } => unreachable!("only the host's own part sees that"),
        }
        host.answer(asked, DONE)
    }
    /// The oldest one's.
    pub fn take_bytes(&mut self, host: &mut Host) {
        let (stream, asked) = self.sends.remove(0);
        let bytes = host.waiting(&asked, 0);
        self.longest = self.longest.max(bytes.len());
        let some = &bytes[..bytes.len().min(self.most)];
        let to = self.open.get_mut(&stream.0);
        to.expect("sends to what isn't open").extend(some);
        host.answer(asked, took(some.len()))
    }
}

/// The same numbers each time. Which request comes when is still up to the CPUs.
pub struct Dice(pub u64);
impl Dice {
    /// Less than `n`. This is Marsaglia's xorshift.
    pub fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// A personality whose programs are the toy's, once they have loaded in its own way.
pub trait Loads<S: Sys>: Send + Sync {
    /// `toy` is the thread's role there.
    fn loads(
        &self,
        cx: &mut Cx<'_, S>,
        payload: &Bytes<S>,
        toy: &dyn ThreadRole<S>,
    ) -> Result<(), StartError>;
}
/// The first thread of such a program. Whatever its children do is just the toy.
pub struct Thread<S: Sys> {
    toy: Ref<dyn ThreadRole<S>>,
    all: &'static dyn Loads<S>,
}
impl<S: Sys> Thread<S> {
    /// From the toy's roles. `all` is the personality.
    pub fn of(
        at: &mut At<'_, Top>,
        pool: &'static Pool<Thread<S>>,
        Roles { process, thread }: Roles<S>,
        all: &'static dyn Loads<S>,
    ) -> Result<Roles<S>, StartError> {
        let thread = Ref::new(at, pool, Thread { toy: thread, all })?;
        let thread = as_dyn!(thread, dyn ThreadRole<S>);
        Ok(Roles { process, thread })
    }
}
impl<S: Sys> Pooled for Thread<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> ThreadRole<S> for Thread<S> {
    fn load(&self, cx: &mut Cx<'_, S>, payload: &Bytes<S>) -> Result<(), StartError> {
        self.all.loads(cx, payload, &*self.toy)
    }
    fn syscall(&self, cx: &mut Cx<'_, S>, imm: u16) {
        self.toy.syscall(cx, imm)
    }
    fn trouble(&self, cx: &mut Cx<'_, S>, trouble: Trouble) {
        self.toy.trouble(cx, trouble)
    }
    fn attention(&self, cx: &mut Cx<'_, S>, alerts: Alerts) {
        self.toy.attention(cx, alerts)
    }
    fn ending(&self, cx: &mut Exiting<'_, S>) {
        self.toy.ending(cx)
    }
}
/// A personality whose programs sleep for an hour, and then are the toy's.
pub struct Sleeper<S: Sys>(Toy<S>, Pool<Thread<S>>, Gate<Never, ObjectL, S>);
pub const SLEEPER: PersonalityName = PersonalityName::of(b"sleeper");
/// So long.
pub const HOUR: Ticks = Ticks(3600 * FakeCpu::HZ);
impl<S: Sys> Default for Sleeper<S> {
    fn default() -> Self {
        Sleeper(Toy::new(|| ()), Pool::new::<S>(), Gate::new(Never))
    }
}
struct Never;
impl State for Never {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "what never comes";
    fn ready(&self, _: &(), (): &()) -> bool {
        false
    }
    fn take(&mut self, _: &(), (): &()) {}
}
impl<S: Sys> Loads<S> for Sleeper<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn loads(
        &self,
        cx: &mut Cx<'_, S>,
        payload: &Bytes<S>,
        toy: &dyn ThreadRole<S>,
    ) -> Result<(), StartError> {
        let until = Until {
            deadline: Some(Ticks(S::A::now().0 + HOUR.0)),
            ..Until::default()
        };
        let slept = self.2.wait(&mut cx.at, &cx.me, (), until);
        assert!(matches!(slept, Err(Ended::TimedOut)), "nobody ends it");
        toy.load(cx, payload)
    }
}
impl<S: Sys> Named for Sleeper<S> {
    const NAME: PersonalityName = SLEEPER;
}
impl<S: Sys> Personality<S> for Sleeper<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let roles = self.0.admit(at, what)?;
        Thread::of(at, &self.1, roles, self)
    }
    fn audit(&self, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        self.0.audit(idle)
    }
}

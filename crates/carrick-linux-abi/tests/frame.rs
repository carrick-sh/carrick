//! Unit and adversarial tests for x86-64 and arm64 signal frame construction and `rt_sigreturn` validation.
//!
//! Pure bytes and numbers, so every test runs for BOTH CPUs on any host and under Miri.
use carrick_arch::{Cause, PAGE, UserVa};
use carrick_linux_abi::{
    Aarch64, AltstackBounds, BadFrame, ChosenStack, Cpu, FrameBuf, FrameView, HandlerEntry,
    LastFault, Pid, RegVal, SigCode, SigInfo, SigStack, SigStackFlag, SigStackFlags, Signal,
    SignalSet, StackChoice, Uid, Word, X86_64, choose_stack, frame,
};
use carrick_wire::{
    Cursor, Writer,
    x86::{MxcsrBits, StReg, XSave},
};

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn sample_x86_regs() -> frame::x86_64::RegsImage {
    frame::x86_64::RegsImage {
        r8: RegVal::new(0x0808_0808_0808_0808),
        r9: RegVal::new(0x0909_0909_0909_0909),
        r10: RegVal::new(0x1010_1010_1010_1010),
        r11: RegVal::new(0x1111_1111_1111_1111),
        r12: RegVal::new(0x1212_1212_1212_1212),
        r13: RegVal::new(0x1313_1313_1313_1313),
        r14: RegVal::new(0x1414_1414_1414_1414),
        r15: RegVal::new(0x1515_1515_1515_1515),
        rdi: RegVal::new(0x1616_1616_1616_1616),
        rsi: RegVal::new(0x1717_1717_1717_1717),
        rbp: RegVal::new(0x1818_1818_1818_1818),
        rbx: RegVal::new(0x1919_1919_1919_1919),
        rdx: RegVal::new(0x2020_2020_2020_2020),
        rax: RegVal::new(0x2121_2121_2121_2121),
        rcx: RegVal::new(0x2222_2222_2222_2222),
        rsp: RegVal::new(0x0000_7fff_1000_0000),
        rip: RegVal::new(0x0000_0000_0040_1234),
        eflags: RegVal::new(0x0481), // CF | SF | DF
    }
}

fn sample_xsave() -> XSave {
    let mut xs = XSave {
        fcw: 0x0f7f,
        fsw: 0x0012,
        ftw: 0x01,
        fop: 0x0123,
        fip: 0x40_2000,
        fdp: 0x70_3000,
        mxcsr: 0x5f81,
        mxcsr_mask: 0xffff,
        xstate_bv: 7,
        ..XSave::default()
    };
    xs.st[0] = StReg {
        mantissa: 0x8000_0000_0000_0001,
        exponent_sign: 0x3fff,
        reserved: [0; 6],
    };
    for i in 0..16 {
        let base = (i as u64 + 1) * 0x0101_0101_0101_0101;
        xs.xmm[i] = [base, !base];
        xs.ymm_hi[i] = [base ^ 0x5555_5555_5555_5555, base ^ 0xaaaa_aaaa_aaaa_aaaa];
    }
    xs
}

fn sample_arm64_regs() -> frame::aarch64::RegsImage {
    let mut general = [RegVal::ZERO; 31];
    for (i, slot) in general.iter_mut().enumerate() {
        *slot = RegVal::new((i as u64 + 1).wrapping_mul(0x0111_0000_2222_0001));
    }
    frame::aarch64::RegsImage {
        general,
        sp: RegVal::new(0x0000_7fff_2000_0000),
        pc: RegVal::new(0x0000_0000_0040_5678),
        pstate: RegVal::new(0xa << 28), // N | C
    }
}

fn sample_arm64_vectors() -> [u128; 32] {
    core::array::from_fn(|i| {
        let lo = (i as u128 + 1) * 0x0102_0304_0506_0708;
        let hi = (i as u128 + 33) * 0x1112_1314_1516_1718;
        lo | (hi << 64)
    })
}

fn write_u32_at(buf: &mut [u8], off: usize, val: u32) {
    Writer::new(&mut buf[off..off + 4]).put(&val).unwrap();
}

fn write_u64_at(buf: &mut [u8], off: usize, val: u64) {
    Writer::new(&mut buf[off..off + 8]).put(&val).unwrap();
}

#[test]
fn cpu_descriptions_capture_linux_differences() {
    assert_eq!(X86_64::ALTSTACK_BOUNDS, AltstackBounds::Checked);
    assert_eq!(Aarch64::ALTSTACK_BOUNDS, AltstackBounds::MemoryOnly);
    assert_eq!(
        X86_64::HANDLER_ENTRY,
        HandlerEntry::ResetVectorsAndDirection
    );
    assert_eq!(Aarch64::HANDLER_ENTRY, HandlerEntry::KeepVectorsAndFlags);
    assert_eq!(X86_64::SIGRETURN_FAULT_CODE, SigCode::KERNEL);
    assert_eq!(Aarch64::SIGRETURN_FAULT_CODE, SigCode::SEGV_ACCERR);
    assert_eq!(X86_64::LONGEST_FRAME, 1488);
    assert_eq!(Aarch64::LONGEST_FRAME, 4720);
    assert_eq!(X86_64::LONGEST_FRAME % 16, 0);
    assert_eq!(Aarch64::LONGEST_FRAME % 16, 0);
}

#[test]
fn x86_frame_leaves_red_zone_untouched() {
    let top = 0x0000_7fff_1000_0000u64;
    let chosen = choose_stack(Word::from(top), SigStack::NONE, StackChoice::Current).unwrap();
    let places = frame::x86_64::frame_below(chosen).unwrap();
    let frame_end = places.bottom.get() + places.len as u64;
    assert!(
        frame_end <= top - frame::x86_64::RED_ZONE,
        "x86-64 frame [{:#x}..{:#x}) intrudes into 128-byte red zone below {:#x}",
        places.bottom.get(),
        frame_end,
        top
    );
    assert_eq!(places.bottom.get() % 16, 8);
    assert_eq!(places.context.get() - places.bottom.get(), 8);
    assert_eq!(places.info.get() - places.bottom.get(), 312);
    assert_eq!(places.extra.get() - places.bottom.get(), 456);
    assert_eq!(places.extra.get() % 64, 0);
}

/// Where a frame ends for a thread whose stack pointer is there, if nothing is in its way.
fn places_below(sp: Word) -> u64 {
    let chosen = choose_stack(sp, SigStack::NONE, StackChoice::Current).unwrap();
    frame::x86_64::frame_below(chosen).unwrap().bottom.get()
}

#[test]
fn x86_and_arm64_altstack_bounds_follow_each_cpu() {
    // Standing on an alternate stack near its bottom: x86-64 rejects underflow, arm64 allows
    // placement and lets page permissions decide.
    let alt_base = 0x2000_0000u64;
    let alt = SigStack::new(Word::from(alt_base), SigStackFlags::NONE, Word::from(8192));
    let low_sp = Word::from(alt_base + 0x100);
    let chosen = choose_stack(low_sp, alt, StackChoice::Alternate).unwrap();
    assert_eq!(chosen.alt_base, Some(Word::from(alt_base)));
    assert!(!chosen.switched_to_alt);
    assert_eq!(frame::x86_64::frame_below(chosen), None);
    let arm_places = frame::aarch64::frame_below(chosen).expect("arm64 does not check ss_sp");
    assert!(arm_places.bottom.get() < alt_base);

    // Very first switch onto a stack shorter than x86-64 frame (e.g. 1024 bytes): x86-64 rejects.
    let tiny = SigStack::new(
        Word::from(0x3000_0000),
        SigStackFlags::NONE,
        Word::from(1024),
    );
    let main_sp = Word::from(0x7000_0000);
    let first = choose_stack(main_sp, tiny, StackChoice::Alternate).unwrap();
    assert!(first.switched_to_alt);
    assert_eq!(frame::x86_64::frame_below(first), None);

    // x86-64 also refuses a frame that ends just where the stack does. One byte more is enough. `other_stack` has asked.
    let at_the_end = |more: u64| {
        let alt = SigStack::new(
            Word::from(places_below(low_sp) - more),
            SigStackFlags::NONE,
            Word::from(8192),
        );
        let chosen = choose_stack(low_sp, alt, StackChoice::Alternate).unwrap();
        assert!(!chosen.switched_to_alt);
        frame::x86_64::frame_below(chosen).is_some()
    };
    assert!(!at_the_end(0), "it ends just where the stack does");
    assert!(at_the_end(1), "it ends one byte above");

    // Near address zero fails on both CPUs.
    for sp in [0u64, 1, 16, 128, 1291, 4703] {
        let near_zero = ChosenStack {
            top: Word::from(sp),
            switched_to_alt: false,
            alt_base: None,
        };
        assert_eq!(
            frame::aarch64::frame_below(near_zero),
            None,
            "arm64 sp={sp}"
        );
        if sp < 1420 {
            assert_eq!(frame::x86_64::frame_below(near_zero), None, "x86 sp={sp}");
        }
    }

    // Overflowing alt.base + alt.len returns None from choose_stack.
    let wraps = SigStack::new(
        Word::from(u64::MAX - 100),
        SigStackFlags::NONE,
        Word::from(4096),
    );
    assert_eq!(choose_stack(main_sp, wraps, StackChoice::Alternate), None);

    // SS_AUTODISARM stack is not reported as `is_under` even when sp lies inside it.
    let disarm = SigStack::new(
        Word::from(0x2000_0000),
        SigStackFlags::NONE.with(SigStackFlag::AUTODISARM),
        Word::from(65536),
    );
    assert!(!disarm.is_under(Word::from(0x2000_8000)));
    assert!(disarm.is_autodisarm());
}

#[test]
fn x86_frame_round_trip_and_modifications() {
    let regs = sample_x86_regs();
    let xs = sample_xsave();
    let mask = SignalSet::from(Signal::SIGUSR2);
    let info = SigInfo::sent(Signal::SIGUSR1, SigCode::TKILL, Some(Pid::FIRST), Uid(0));
    let chosen = choose_stack(regs.rsp.word(), SigStack::NONE, StackChoice::Current).unwrap();
    let places = frame::x86_64::frame_below(chosen).unwrap();

    let mut buf = vec![0u8; frame::x86_64::FRAME_LEN];
    let restorer = Word::from(0x0040_9999);
    assert!(frame::x86_64::write_frame(
        FrameBuf::new(&mut buf),
        &frame::x86_64::FrameData {
            places,
            restorer,
            regs: &regs,
            stack: SigStack::NONE,
            mask,
            info: &info,
            fault: LastFault::NONE,
            vectors: &xs,
        },
    ));

    // Verify pretcode at +0 and SigInfo at +312.
    let got_ret: Word = Cursor::new(&buf[..8]).take().unwrap();
    assert_eq!(got_ret, restorer);
    let got_sig: u32 = Cursor::starting(&buf, 312).unwrap().take().unwrap();
    assert_eq!(got_sig, u32::from(Signal::SIGUSR1.get()));

    // Validate ucontext (+8..+312).
    let uc_bytes = &buf[8..8 + frame::x86_64::UCONTEXT_LEN];
    let plan = frame::x86_64::validate_ucontext(FrameView::new(uc_bytes)).unwrap();
    let restored = frame::x86_64::read_ucontext(FrameView::new(uc_bytes)).unwrap();
    assert_eq!(restored.regs.r12, regs.r12);
    assert_eq!(restored.regs.rip, regs.rip);
    assert_eq!(restored.regs.rsp, regs.rsp);
    assert_eq!(
        restored.regs.eflags.get(),
        regs.eflags.get() | frame::x86_64::SAVED_ALWAYS_RFLAGS
    );
    assert_eq!(restored.mask, mask);
    let fp_va = match plan {
        frame::x86_64::FpstatePlan::LegacyAt(va) => va,
        frame::x86_64::FpstatePlan::Reset => panic!("expected fpstate pointer"),
    };
    assert_eq!(fp_va, places.extra);

    // Validate fpstate legacy + tail (+456..+1292).
    let fp_bytes = &buf[456..456 + frame::x86_64::FPSTATE_LEN];
    let need = frame::x86_64::inspect_fpstate_legacy(
        FrameView::new(&fp_bytes[..frame::x86_64::FXSAVE_LEN]),
        fp_va,
        MxcsrBits::of(&xs),
    )
    .unwrap();
    let tail_va = match need {
        frame::x86_64::FpstateNeed::ExtendedAt(va) => va,
        frame::x86_64::FpstateNeed::LegacyOnly => panic!("expected extended xsave"),
    };
    assert_eq!(tail_va.get(), fp_va.get() + 512);
    let mode =
        frame::x86_64::validate_whole_fpstate(FrameView::new(fp_bytes), fp_va, MxcsrBits::of(&xs))
            .unwrap();
    assert_eq!(mode, frame::x86_64::FpstateMode::Extended);

    let mut restored = XSave::default();
    frame::x86_64::apply_fpstate(mode, FrameView::new(fp_bytes), &mut restored);
    assert_eq!(restored.fcw, xs.fcw);
    assert_eq!(restored.mxcsr, xs.mxcsr);
    assert_eq!(restored.st[0], xs.st[0]);
    assert_eq!(restored.xmm, xs.xmm);
    assert_eq!(restored.ymm_hi, xs.ymm_hi);
    assert_eq!(restored.xstate_bv, 7);

    // Legacy fallback on broken magic1 and broken magic2 zeroes ymm_hi while restoring xmm.
    let mut bad_m1 = fp_bytes.to_vec();
    write_u32_at(&mut bad_m1, 464, 0xdead_beef);
    assert_eq!(
        frame::x86_64::inspect_fpstate_legacy(
            FrameView::new(&bad_m1[..512]),
            fp_va,
            MxcsrBits::of(&xs)
        ),
        Ok(frame::x86_64::FpstateNeed::LegacyOnly)
    );
    let mut leg = XSave::default();
    frame::x86_64::apply_fpstate(
        frame::x86_64::FpstateMode::LegacyOnly,
        FrameView::new(&bad_m1[..512]),
        &mut leg,
    );
    assert_eq!(leg.xmm[0], xs.xmm[0]);
    assert_eq!(leg.ymm_hi[0], [0, 0]);
    assert_eq!(leg.xstate_bv, 3);

    let mut bad_m2 = fp_bytes.to_vec();
    write_u32_at(&mut bad_m2, 832, 0xdead_beef);
    assert_eq!(
        frame::x86_64::validate_whole_fpstate(FrameView::new(&bad_m2), fp_va, MxcsrBits::of(&xs)),
        Ok(frame::x86_64::FpstateMode::LegacyOnly)
    );
}

#[test]
fn arm64_frame_round_trip_and_esr() {
    let regs = sample_arm64_regs();
    let vecs = sample_arm64_vectors();
    let mask = SignalSet::from(Signal::SIGUSR2);
    let info = SigInfo::fault(
        Signal::SIGSEGV,
        SigCode::SEGV_ACCERR,
        Word::from(0x1234_5678_9abc),
    );
    let chosen = choose_stack(regs.sp.word(), SigStack::NONE, StackChoice::Current).unwrap();
    let places = frame::aarch64::frame_below(chosen).unwrap();
    assert_eq!(regs.sp.get() - places.bottom.get(), 4704);
    assert_eq!(places.bottom.get() % 16, 0);
    assert_eq!(places.info, places.bottom);
    assert_eq!(places.context.get() - places.bottom.get(), 128);
    assert_eq!(places.extra.get() - places.bottom.get(), 4688);

    let mut buf = vec![0u8; frame::aarch64::FRAME_LEN];
    let fpcr = RegVal::new(0x00c0_0000);
    let fpsr = RegVal::new(0x0000_001f);
    assert!(frame::aarch64::write_frame(
        FrameBuf::new(&mut buf),
        &frame::aarch64::FrameData {
            regs: &regs,
            stack: SigStack::NONE,
            mask,
            info: &info,
            fault: LastFault::NONE,
            vectors: &vecs,
            fpcr,
            fpsr,
        },
    ));

    // Check SigInfo address at offset 16.
    let si_addr: u64 = Cursor::starting(&buf, 16).unwrap().take().unwrap();
    assert_eq!(si_addr, 0x1234_5678_9abc);

    // Check AAPCS64 frame record at +4688: [x29, x30].
    let fp: RegVal = Cursor::starting(&buf, 4688).unwrap().take().unwrap();
    let lr: RegVal = Cursor::starting(&buf, 4696).unwrap().take().unwrap();
    assert_eq!(fp, regs.general[29]);
    assert_eq!(lr, regs.general[30]);

    // Validate ucontext (+128..+4688).
    let mut uc = buf[128..128 + frame::aarch64::UCONTEXT_LEN].to_vec();
    let fpsimd = frame::aarch64::validate_ucontext(FrameView::new(&uc)).unwrap();
    let mut got_general = [0u64; 31];
    let meta = frame::aarch64::read_ucontext_into(FrameView::new(&uc), &mut got_general).unwrap();
    assert_eq!(got_general.map(RegVal::new), regs.general);
    assert_eq!(meta.sp, regs.sp);
    assert_eq!(meta.pc, regs.pc);
    assert_eq!(meta.pstate, regs.pstate);
    assert_eq!(meta.mask, mask);
    let mut got_vecs = [0u128; 32];
    let (got_fpcr, got_fpsr) =
        frame::aarch64::read_fpsimd(FrameView::new(&uc), fpsimd, &mut got_vecs).unwrap();
    assert_eq!(got_fpcr, fpcr);
    assert_eq!(got_fpsr, fpsr);
    assert_eq!(got_vecs, vecs);

    // Adding a valid ESR record after FPSIMD is accepted.
    let esr_off = frame::aarch64::UCONTEXT_HEAD_LEN + 528;
    write_u32_at(&mut uc, esr_off, frame::aarch64::ESR_MAGIC);
    write_u32_at(&mut uc, esr_off + 4, frame::aarch64::ESR_SIZE);
    write_u32_at(&mut uc, esr_off + 16, 0);
    write_u32_at(&mut uc, esr_off + 20, 0);
    assert!(frame::aarch64::validate_ucontext(FrameView::new(&uc)).is_ok());
}

/// The kernel has room for a frame in two pieces, and the first one is a page. What is written there, and what is read from there, is
/// the same as in one piece.
#[test]
fn arm64_frame_lies_in_two_pieces() {
    let regs = sample_arm64_regs();
    let vecs = sample_arm64_vectors();
    let data = frame::aarch64::FrameData {
        regs: &regs,
        stack: SigStack::NONE,
        mask: SignalSet::from(Signal::SIGUSR2),
        info: &SigInfo::sent(Signal::SIGUSR1, SigCode::TKILL, Some(Pid::FIRST), Uid(0)),
        fault: LastFault::NONE,
        vectors: &vecs,
        fpcr: RegVal::new(0x00c0_0000),
        fpsr: RegVal::new(0x0000_001f),
    };
    // What was there before counts for nothing.
    let mut whole = vec![0xaa; frame::aarch64::FRAME_LEN];
    assert!(frame::aarch64::write_frame(
        FrameBuf::new(&mut whole),
        &data
    ));
    let mut first = vec![0xbb; PAGE];
    let mut rest = vec![0xcc; frame::aarch64::FRAME_LEN - PAGE];
    assert!(
        frame::aarch64::write_frame(FrameBuf::in_two(&mut first, &mut rest), &data),
        "there is room for it in two pieces"
    );
    assert!(
        [&first[..], &rest[..]].concat() == whole,
        "it's another frame"
    );

    // Any part of it, before the cut, over it and behind it.
    for (start, len) in [
        (0, whole.len()),
        (1, PAGE - 1),
        (1, PAGE),
        (PAGE - 1, 1),
        (PAGE - 1, 2),
        (PAGE, 8),
        (PAGE + 1, 0),
        (whole.len(), 0),
    ] {
        let both = FrameBuf::in_two(&mut first, &mut rest);
        let part = both.part(start, len).expect("it's a part");
        assert!(
            part.concat() == whole[start..start + len],
            "{len} from {start}"
        );
    }
    let past = FrameBuf::in_two(&mut first, &mut rest);
    assert!(
        past.part(PAGE, whole.len() - PAGE + 1).is_none(),
        "past its end"
    );

    let uc_len = frame::aarch64::UCONTEXT_LEN;
    let context = FrameView::in_two(&first, &rest).slice(frame::aarch64::SIGINFO_LEN, uc_len);
    let context = context.expect("a context");
    assert_eq!(context.len(), uc_len);
    let fpsimd = frame::aarch64::validate_ucontext(context).expect("it's right");
    let mut general = [0u64; 31];
    let meta = frame::aarch64::read_ucontext_into(context, &mut general).expect("registers");
    assert_eq!(general.map(RegVal::new), regs.general);
    assert_eq!((meta.sp, meta.pc, meta.mask), (regs.sp, regs.pc, data.mask));
    let mut got = [0u128; 32];
    let said = frame::aarch64::read_fpsimd(context, fpsimd, &mut got);
    assert_eq!((said, got), (Some((data.fpcr, data.fpsr)), vecs));
}

#[test]
fn rt_sigreturn_filters_or_rejects_forbidden_flags() {
    // x86-64: forbidden RFLAGS bits (IOPL, NT, RF, VM, VIF, VIP, ID, upper bits) are silently ignored.
    let forbidden = (3u64 << 12)
        | (1 << 14)
        | (1 << 16)
        | (1 << 17)
        | (1 << 19)
        | (1 << 20)
        | (1 << 21)
        | (1 << 32);
    let restored =
        frame::x86_64::restore_rflags(RegVal::new(0x202), RegVal::new(forbidden | 0x0481));
    assert_eq!(
        restored.get() & forbidden,
        0,
        "x86-64 rt_sigreturn allowed forbidden RFLAGS bits: {:#x}",
        restored.get()
    );
    assert_eq!(restored.get() & 0x0481, 0x0481);

    // arm64: forbidden pstate mode/AArch32/DAIF bits are rejected.
    let regs = sample_arm64_regs();
    let vecs = sample_arm64_vectors();
    let mut buf = vec![0u8; frame::aarch64::FRAME_LEN];
    assert!(frame::aarch64::write_frame(
        FrameBuf::new(&mut buf),
        &frame::aarch64::FrameData {
            regs: &regs,
            stack: SigStack::NONE,
            mask: SignalSet::EMPTY,
            info: &SigInfo::EMPTY,
            fault: LastFault::NONE,
            vectors: &vecs,
            fpcr: RegVal::ZERO,
            fpsr: RegVal::ZERO,
        },
    ));
    let base_uc = &buf[128..128 + frame::aarch64::UCONTEXT_LEN];
    for bad in [1u64, 4, 5, 0x10, 1 << 6, 1 << 7, 1 << 8, 1 << 9] {
        let mut uc = base_uc.to_vec();
        write_u64_at(&mut uc, 448, regs.pstate.get() | bad);
        assert_eq!(
            frame::aarch64::validate_ucontext(FrameView::new(&uc)),
            Err((BadFrame::BadFlags, regs.sp.word())),
            "arm64 rt_sigreturn allowed forbidden pstate bit {bad:#x}"
        );
    }
}

/// Real Linux has said all of this: `loose_frames` in the ladder's programs.
/// How `rt_sigreturn` takes these vector registers, of a frame that has them there.
fn takes_vectors(
    fp: &[u8],
    at: UserVa,
    bits: MxcsrBits,
) -> Result<frame::x86_64::FpstateMode, BadFrame> {
    use frame::x86_64::{
        FXSAVE_LEN, FpstateMode, FpstateNeed, inspect_fpstate_legacy, validate_whole_fpstate,
    };
    match inspect_fpstate_legacy(FrameView::new(&fp[..FXSAVE_LEN]), at, bits)? {
        FpstateNeed::LegacyOnly => Ok(FpstateMode::LegacyOnly),
        FpstateNeed::ExtendedAt(_) => validate_whole_fpstate(FrameView::new(fp), at, bits),
    }
}

#[test]
fn an_x86_frame_may_be_loose() {
    use frame::x86_64::{
        FpstateMode, FpstatePlan, UC_FLAGS, UC_STRICT_RESTORE_SS, validate_ucontext,
    };
    let regs = sample_x86_regs();
    let xs = sample_xsave();
    let chosen = choose_stack(regs.rsp.word(), SigStack::NONE, StackChoice::Current).unwrap();
    let places = frame::x86_64::frame_below(chosen).unwrap();
    let mut buf = vec![0u8; frame::x86_64::FRAME_LEN];
    assert!(frame::x86_64::write_frame(
        FrameBuf::new(&mut buf),
        &frame::x86_64::FrameData {
            places,
            restorer: Word::from(0x40_1000),
            regs: &regs,
            stack: SigStack::NONE,
            mask: SignalSet::EMPTY,
            info: &SigInfo::EMPTY,
            fault: LastFault::NONE,
            vectors: &xs,
        },
    ));
    let base_uc = &buf[8..8 + frame::x86_64::UCONTEXT_LEN];
    let base_fp = &buf[456..456 + frame::x86_64::FPSTATE_LEN];

    // Its segments. Nobody looks at the last two bits of one, and at `ss` only if a flag wants that.
    const LOOSE: u64 = UC_FLAGS & !UC_STRICT_RESTORE_SS;
    for (flags, cs, ss, is_right) in [
        (UC_FLAGS, 0x33u16, 0x2bu16, true),
        (UC_FLAGS, 0x33, 0x28, true),
        (UC_FLAGS, 0x33, 0, false),
        (UC_FLAGS, 0x33, 0x18, false),
        (UC_FLAGS, 0x33, 0x33, false),
        (u64::MAX, 0x33, 0, false),
        (LOOSE, 0x33, 0, true),
        (LOOSE, 0x33, 0x18, true),
        (LOOSE, 0x33, 0x33, true),
        (0, 0x33, 0xffff, true),
        (0, 0x30, 0, true),
        (0, 0, 0x2b, false),
        (0, 0x2b, 0x2b, false),
    ] {
        let mut uc = base_uc.to_vec();
        write_u64_at(&mut uc, 0, flags);
        Writer::new(&mut uc[184..186]).put(&cs).unwrap();
        Writer::new(&mut uc[190..192]).put(&ss).unwrap();
        let said = validate_ucontext(FrameView::new(&uc));
        assert_eq!(
            said.err(),
            (!is_right).then_some(BadFrame::BadSegment),
            "flags {flags:#x}, cs {cs:#x} and ss {ss:#x}"
        );
    }

    // Where its vector registers lie. Whole ones need a multiple of 64, and all others one of 16.
    let mut short = base_fp.to_vec();
    write_u32_at(&mut short, 464, 0);
    let mut without_end = base_fp.to_vec();
    write_u32_at(&mut without_end, frame::x86_64::FPSTATE_LEN - 4, 0);
    let refused = Err(BadFrame::BadFpstate);
    for (what, fp, tells_mode) in [
        ("whole registers", base_fp, FpstateMode::Extended),
        ("short ones", &short, FpstateMode::LegacyOnly),
        ("some without an end", &without_end, FpstateMode::LegacyOnly),
    ] {
        for behind in [0u64, 1, 8, 16, 32, 48] {
            let mut uc = base_uc.to_vec();
            write_u64_at(&mut uc, 224, places.extra.get() + behind);
            let said = match validate_ucontext(FrameView::new(&uc)) {
                Err(why) => Err(why),
                Ok(FpstatePlan::Reset) => Ok(FpstateMode::Reset),
                Ok(FpstatePlan::LegacyAt(at)) => takes_vectors(fp, at, MxcsrBits::of(&xs)),
            };
            let round = if tells_mode == FpstateMode::Extended {
                64
            } else {
                16
            };
            let right = if behind % round == 0 {
                Ok(tells_mode)
            } else {
                refused
            };
            assert_eq!(
                said, right,
                "{what}, {behind} bytes behind a multiple of 64"
            );
        }
    }
}

/// A frame says twice which kinds of registers it has: `xfeatures` is the kernel's own word, and the CPU has `XSTATE_BV`. Only what both have
/// comes back, and `MXCSR` with SSE. All else is as in a new program. `kinds_in_frames` asks real Linux, with the same numbers.
#[test]
fn an_x86_frame_says_which_kinds_come_back() {
    use frame::x86_64::{FPSTATE_LEN, FXSAVE_LEN, FrameData, apply_fpstate, frame_below};
    const NEW: u32 = 0x1f80;
    const FRAMES: u32 = 0x5f81;
    const IMPOSSIBLE: u32 = 1 << 31 | FRAMES;
    const UNKNOWN: u64 = 1 << 62;
    let regs = sample_x86_regs();
    let xs = sample_xsave();
    let chosen = choose_stack(regs.rsp.word(), SigStack::NONE, StackChoice::Current).unwrap();
    let places = frame_below(chosen).unwrap();
    let mut buf = vec![0u8; frame::x86_64::FRAME_LEN];
    assert!(frame::x86_64::write_frame(
        FrameBuf::new(&mut buf),
        &FrameData {
            places,
            restorer: Word::from(0x40_1000),
            regs: &regs,
            stack: SigStack::NONE,
            mask: SignalSet::EMPTY,
            info: &SigInfo::EMPTY,
            fault: LastFault::NONE,
            vectors: &xs,
        },
    ));
    let whole = &buf[456..456 + FPSTATE_LEN];
    // Which kinds the CPU loads from it, and which `MXCSR`.
    let loads = |fp: &[u8]| {
        let mode = takes_vectors(fp, places.extra, MxcsrBits::of(&xs)).ok()?;
        let mut into = sample_xsave();
        apply_fpstate(mode, FrameView::new(fp), &mut into);
        Some((into.xstate_bv, into.mxcsr))
    };
    let frame = |xfeatures: u64, xstate_bv: u64, mxcsr: u32| {
        let mut fp = whole.to_vec();
        write_u32_at(&mut fp, 24, mxcsr);
        write_u64_at(&mut fp, 472, xfeatures);
        write_u64_at(&mut fp, FXSAVE_LEN, xstate_bv);
        fp
    };
    for xfeatures in 0..8 {
        let has_sse = xfeatures & 2 != 0;
        let mxcsr = if has_sse { FRAMES } else { NEW };
        for xstate_bv in 0..8 {
            assert_eq!(
                loads(&frame(xfeatures, xstate_bv, FRAMES)),
                Some((xfeatures & xstate_bv, mxcsr)),
                "xfeatures {xfeatures:#x} and XSTATE_BV {xstate_bv:#x}"
            )
        }
        // The CPU looks at `MXCSR` for SSE and for AVX.
        let is_seen = xfeatures & 6 != 0;
        assert_eq!(
            loads(&frame(xfeatures, 7, IMPOSSIBLE)),
            (!is_seen).then_some((xfeatures, NEW)),
            "xfeatures {xfeatures:#x} and an MXCSR that no CPU takes"
        );
        // Without one of its two marks, it's the 512 bytes of `fxsave`, whatever `xfeatures` says.
        for (which, mark) in [("first", 464), ("last", FPSTATE_LEN - 4)] {
            let mut fp = frame(xfeatures, 0, FRAMES);
            write_u32_at(&mut fp, mark, 0);
            let what = format!("xfeatures {xfeatures:#x}, without the {which} mark");
            assert_eq!(loads(&fp), Some((3, FRAMES)), "{what}");
            write_u32_at(&mut fp, 24, IMPOSSIBLE);
            assert_eq!(loads(&fp), None, "{what}, and no CPU takes its MXCSR")
        }
    }
    // A bit that no CPU knows. Only the CPU's own word may not have it.
    for (xfeatures, xstate_bv, right) in [
        (UNKNOWN | 7, 7, Some((7, FRAMES))),
        (UNKNOWN, 7, Some((0, NEW))),
        (7, UNKNOWN | 7, None),
        (0, UNKNOWN, None),
        (UNKNOWN | 7, UNKNOWN | 7, None),
    ] {
        assert_eq!(
            loads(&frame(xfeatures, xstate_bv, FRAMES)),
            right,
            "xfeatures {xfeatures:#x} and XSTATE_BV {xstate_bv:#x}"
        )
    }
}

#[test]
fn forged_x86_and_arm64_frames_are_rejected() {
    // x86-64 forged segments, rip, fpstate.
    let regs = sample_x86_regs();
    let xs = sample_xsave();
    let chosen = choose_stack(regs.rsp.word(), SigStack::NONE, StackChoice::Current).unwrap();
    let places = frame::x86_64::frame_below(chosen).unwrap();
    let mut buf = vec![0u8; frame::x86_64::FRAME_LEN];
    assert!(frame::x86_64::write_frame(
        FrameBuf::new(&mut buf),
        &frame::x86_64::FrameData {
            places,
            restorer: Word::from(0x40_1000),
            regs: &regs,
            stack: SigStack::NONE,
            mask: SignalSet::EMPTY,
            info: &SigInfo::EMPTY,
            fault: LastFault::NONE,
            vectors: &xs,
        },
    ));
    let base_uc = &buf[8..8 + frame::x86_64::UCONTEXT_LEN];
    let base_fp = &buf[456..456 + frame::x86_64::FPSTATE_LEN];

    // Bad CS / SS.
    for (off, val) in [(184, 0u16), (184, 0x10), (184, 0x2b), (190, 0), (190, 0x33)] {
        let mut uc = base_uc.to_vec();
        Writer::new(&mut uc[off..off + 2]).put(&val).unwrap();
        assert_eq!(
            frame::x86_64::validate_ucontext(FrameView::new(&uc)),
            Err(BadFrame::BadSegment)
        );
    }
    // No CPU goes to an address in neither half. It goes to one in the kernel's, and hears there that it may not.
    let as_it_was = frame::x86_64::validate_ucontext(FrameView::new(base_uc));
    for (rip, want) in [
        (1u64 << 62, Err(BadFrame::BadPc)),
        (1 << 47, Err(BadFrame::BadPc)),
        (0xffff_8000_0000_0000, as_it_was),
        ((1 << 47) - 1, as_it_was),
        (0xffff_ffff_fff0_0000, as_it_was),
    ] {
        let mut uc = base_uc.to_vec();
        write_u64_at(&mut uc, 168, rip);
        assert_eq!(
            frame::x86_64::validate_ucontext(FrameView::new(&uc)),
            want,
            "the program goes to {rip:#x}"
        );
    }
    // Bad fpstate pointer: unaligned, kernel, non-canonical.
    for bad_fp in [
        places.extra.get() + 1,
        places.extra.get() + 8,
        0xffff_ffff_8000_0000,
        1 << 62,
    ] {
        let mut uc = base_uc.to_vec();
        write_u64_at(&mut uc, 224, bad_fp);
        assert_eq!(
            frame::x86_64::validate_ucontext(FrameView::new(&uc)),
            Err(BadFrame::BadFpstate)
        );
    }
    // Null fpstate resets vectors.
    {
        let mut uc = base_uc.to_vec();
        write_u64_at(&mut uc, 224, 0);
        let plan = frame::x86_64::validate_ucontext(FrameView::new(&uc)).unwrap();
        assert_eq!(plan, frame::x86_64::FpstatePlan::Reset);
    }
    // Bad MXCSR reserved bits.
    {
        let mut fp = base_fp.to_vec();
        write_u32_at(&mut fp, 24, 0xffff_1f80);
        let looks = |fp: &[u8], bits: MxcsrBits| {
            frame::x86_64::inspect_fpstate_legacy(FrameView::new(&fp[..512]), places.extra, bits)
        };
        let intel = MxcsrBits::of(&xs);
        assert_eq!(looks(&fp, intel), Err(BadFrame::BadFpstate));
        // AMD's CPUs have bit 17 too, and a program may have set it. Only the CPU says whether it's there, and not the frame.
        write_u32_at(&mut fp, 24, 0x2_1f80);
        write_u32_at(&mut fp, 28, 0x2_ffff);
        let amd = MxcsrBits::of(&XSave {
            mxcsr_mask: 0x2_ffff,
            ..XSave::default()
        });
        assert_eq!(
            looks(&fp, intel),
            Err(BadFrame::BadFpstate),
            "bit 17 of a CPU that hasn't got it"
        );
        assert!(looks(&fp, amd).is_ok(), "bit 17 of a CPU that has it");
    }
    // Bad xstate_bv, xcomp_bv, header_reserved[0].
    for (off, val) in [(512, (1u64 << 60) | 7), (520, 1u64 << 63), (528, 1u64)] {
        let mut fp = base_fp.to_vec();
        write_u64_at(&mut fp, off, val);
        assert_eq!(
            frame::x86_64::validate_whole_fpstate(
                FrameView::new(&fp),
                places.extra,
                MxcsrBits::of(&xs)
            ),
            Err(BadFrame::BadFpstate)
        );
    }

    // arm64 forged pc & tagged records.
    let aregs = sample_arm64_regs();
    let avecs = sample_arm64_vectors();
    let mut abuf = vec![0u8; frame::aarch64::FRAME_LEN];
    assert!(frame::aarch64::write_frame(
        FrameBuf::new(&mut abuf),
        &frame::aarch64::FrameData {
            regs: &aregs,
            stack: SigStack::NONE,
            mask: SignalSet::EMPTY,
            info: &SigInfo::EMPTY,
            fault: LastFault::NONE,
            vectors: &avecs,
            fpcr: RegVal::ZERO,
            fpsr: RegVal::ZERO,
        },
    ));
    let abase = &abuf[128..128 + frame::aarch64::UCONTEXT_LEN];
    // It goes to the kernel's half, and hears there that it may not.
    {
        let mut uc = abase.to_vec();
        write_u64_at(&mut uc, 440, 0xffff_ffff_fff0_0000);
        assert_eq!(
            frame::aarch64::validate_ucontext(FrameView::new(&uc)),
            frame::aarch64::validate_ucontext(FrameView::new(abase)),
            "a program on arm64 goes to the kernel's half"
        );
    }
    // Missing FPSIMD.
    {
        let mut uc = abase.to_vec();
        write_u32_at(&mut uc, 464, 0);
        write_u32_at(&mut uc, 468, 0);
        assert_eq!(
            frame::aarch64::validate_ucontext(FrameView::new(&uc)),
            Err((BadFrame::BadRecords, aregs.sp.word()))
        );
    }
    // Duplicate FPSIMD.
    {
        let mut uc = abase.to_vec();
        let copy = uc[464..464 + 528].to_vec();
        uc[464 + 528..464 + 1056].copy_from_slice(&copy);
        assert_eq!(
            frame::aarch64::validate_ucontext(FrameView::new(&uc)),
            Err((BadFrame::BadRecords, aregs.sp.word()))
        );
    }
    // Unknown magic, size < 8, size % 16 != 0, wrong FPSIMD size, overflow, u32 wrap, missing terminator.
    for mutate in [
        (|uc: &mut [u8]| {
            write_u32_at(uc, 464 + 528, 0x1234_5678);
            write_u32_at(uc, 464 + 532, 16);
        }) as fn(&mut [u8]),
        |uc| {
            write_u32_at(uc, 464 + 528, frame::aarch64::ESR_MAGIC);
            write_u32_at(uc, 464 + 532, 4);
        },
        |uc| {
            write_u32_at(uc, 464 + 528, frame::aarch64::ESR_MAGIC);
            write_u32_at(uc, 464 + 532, 24);
        },
        |uc| {
            write_u32_at(uc, 464, frame::aarch64::FPSIMD_MAGIC);
            write_u32_at(uc, 468, 512);
        },
        |uc| {
            write_u32_at(uc, 464 + 528, frame::aarch64::ESR_MAGIC);
            write_u32_at(uc, 464 + 532, 4096);
        },
        |uc| {
            write_u32_at(uc, 464 + 528, frame::aarch64::ESR_MAGIC);
            write_u32_at(uc, 464 + 532, 0xffff_fff0);
        },
        |uc| {
            let mut off = 528;
            while off < 4096 {
                write_u32_at(uc, 464 + off, frame::aarch64::ESR_MAGIC);
                write_u32_at(uc, 464 + off + 4, 16);
                off += 16;
            }
        },
    ] {
        let mut uc = abase.to_vec();
        mutate(&mut uc);
        assert_eq!(
            frame::aarch64::validate_ucontext(FrameView::new(&uc)),
            Err((BadFrame::BadRecords, aregs.sp.word()))
        );
    }
}

#[test]
fn random_byte_strings_never_panic_on_either_cpu() {
    let mut seed = 0x4825_0005_b00b_cafeu64;
    let mut x86_buf = [0u8; frame::x86_64::FPSTATE_LEN];
    let mut arm_buf = vec![0u8; frame::aarch64::UCONTEXT_LEN];
    let dummy_va = UserVa::new(0x1000_0000).unwrap();

    for round in 0..256u32 {
        let len_x86 = (splitmix64(&mut seed) as usize) % (x86_buf.len() + 1);
        for chunk in x86_buf[..len_x86].chunks_mut(8) {
            let n = splitmix64(&mut seed);
            chunk.copy_from_slice(&carrick_wire::bytes_of(&n)[..chunk.len()]);
        }
        // Sometimes inject valid CS/SS or FPSIMD magic to exercise deeper parser branches.
        if round % 4 == 0 && len_x86 >= frame::x86_64::UCONTEXT_LEN {
            Writer::new(&mut x86_buf[184..186])
                .put(&frame::x86_64::USER_CS)
                .unwrap();
            Writer::new(&mut x86_buf[190..192])
                .put(&frame::x86_64::USER_SS)
                .unwrap();
        }
        let _ = frame::x86_64::validate_ucontext(FrameView::new(&x86_buf[..len_x86]));
        if let Ok(frame::x86_64::FpstateNeed::ExtendedAt(_)) = frame::x86_64::inspect_fpstate_legacy(
            FrameView::new(&x86_buf[..len_x86]),
            dummy_va,
            MxcsrBits::of(&XSave::default()),
        ) && len_x86 >= frame::x86_64::FPSTATE_LEN
            && let Ok(mode) = frame::x86_64::validate_whole_fpstate(
                FrameView::new(&x86_buf[..len_x86]),
                dummy_va,
                MxcsrBits::of(&XSave::default()),
            )
        {
            let mut dst = XSave::default();
            frame::x86_64::apply_fpstate(mode, FrameView::new(&x86_buf[..len_x86]), &mut dst);
        }

        let len_arm = if round % 2 == 0 {
            frame::aarch64::UCONTEXT_LEN
        } else {
            (splitmix64(&mut seed) as usize) % (arm_buf.len() + 1)
        };
        for chunk in arm_buf[..len_arm].chunks_mut(8) {
            let n = splitmix64(&mut seed);
            chunk.copy_from_slice(&carrick_wire::bytes_of(&n)[..chunk.len()]);
        }
        if round % 4 == 0 && len_arm == frame::aarch64::UCONTEXT_LEN {
            write_u64_at(&mut arm_buf, 440, 0x40_1000);
            write_u64_at(&mut arm_buf, 448, 0);
            write_u32_at(&mut arm_buf, 464, frame::aarch64::FPSIMD_MAGIC);
            write_u32_at(&mut arm_buf, 468, frame::aarch64::FPSIMD_SIZE);
        }
        if let Ok(fpsimd) = frame::aarch64::validate_ucontext(FrameView::new(&arm_buf[..len_arm])) {
            let mut vecs = [0u128; 32];
            assert!(
                frame::aarch64::read_fpsimd(FrameView::new(&arm_buf[..len_arm]), fpsimd, &mut vecs)
                    .is_some()
            );
        }
    }
}

#[test]
fn x86_frame_and_minsigstksz_follow_cpuid_xsave_size() {
    use frame::x86_64::{
        FPSTATE_OFFSET, MAGIC2_LEN, RED_ZONE, XSaveSize, fpstate_len_for_xsave,
        frame_len_for_xsave, min_sigstack_for_xsave,
    };

    // Values below legacy FXSAVE + XSAVE header (576 bytes) are rejected.
    assert_eq!(XSaveSize::from_cpuid(0), None);
    assert_eq!(XSaveSize::from_cpuid(512), None);
    assert_eq!(XSaveSize::from_cpuid(575), None);

    // No AVX (576), AVX (832), AVX-512 without MPX gap (2432), and AVX-512 with Intel MPX gap (2688):
    // frame size and AT_MINSIGSTKSZ both follow solely from the CPUID(0xD, 0) XSAVE size.
    let cases = [
        (
            "no AVX (x87+SSE)",
            576u32,
            XSaveSize::NO_AVX,
            1036usize,
            1232usize,
            true,
        ),
        (
            "AVX (x87+SSE+AVX)",
            832u32,
            XSaveSize::AVX,
            1292,
            1488,
            true,
        ),
        (
            "AVX-512 (no MPX gap)",
            2432u32,
            XSaveSize::AVX512_COMPACT_LAYOUT,
            2892,
            3088,
            false,
        ),
        (
            "AVX-512 (Intel MPX gap)",
            2688u32,
            XSaveSize::AVX512_INTEL_LAYOUT,
            3148,
            3344,
            false,
        ),
    ];
    const MINSIGSTKSZ_X86: usize = 2048;
    for (name, cpuid_ebx, expected_size, want_frame, want_min, fits_2048) in cases {
        let size = XSaveSize::from_cpuid(cpuid_ebx).expect(name);
        assert_eq!(size, expected_size, "{name}");
        assert_eq!(size.bytes(), cpuid_ebx as usize, "{name}");
        assert_eq!(
            fpstate_len_for_xsave(size),
            cpuid_ebx as usize + MAGIC2_LEN,
            "{name}"
        );
        let frame_len = frame_len_for_xsave(size);
        let min_sig = min_sigstack_for_xsave(size);
        assert_eq!(frame_len, want_frame, "{name}: frame_len");
        assert_eq!(min_sig, want_min, "{name}: AT_MINSIGSTKSZ");
        assert_eq!(min_sig % 16, 0, "{name}: AT_MINSIGSTKSZ is 16-byte aligned");
        assert_eq!(
            frame_len < MINSIGSTKSZ_X86,
            fits_2048,
            "{name}: fits inside fixed 2048-byte altstack"
        );
        // Verify exhaustively across every 64-byte stack-pointer residue that AT_MINSIGSTKSZ
        // covers red zone + 64B fpstate alignment + frame and is tight within 16 bytes.
        let mut worst = 0usize;
        for residue in 0u64..64 {
            let pre_sp = 0x7fff_0000_0000u64 + residue;
            let after_red = pre_sp - RED_ZONE;
            let fp_len = fpstate_len_for_xsave(size) as u64;
            let fp_at = (after_red - fp_len) & !63;
            let entry_rsp = fp_at - FPSTATE_OFFSET as u64;
            let used = (pre_sp - entry_rsp) as usize;
            worst = worst.max(used);
        }
        assert!(min_sig >= worst, "{name}: {min_sig} < worst {worst}");
        assert!(min_sig - worst < 16, "{name}: {min_sig} vs worst {worst}");
    }

    // Both Cpu::FRAME_ROOM and Cpu::LONGEST_FRAME (AT_MINSIGSTKSZ) derive from the same place.
    assert_eq!(X86_64::FRAME_ROOM, frame_len_for_xsave(XSaveSize::AVX));
    assert_eq!(
        X86_64::LONGEST_FRAME,
        min_sigstack_for_xsave(XSaveSize::AVX)
    );
    assert_eq!(Aarch64::FRAME_ROOM, frame::aarch64::FRAME_LEN);
    assert_eq!(
        Aarch64::LONGEST_FRAME,
        frame::aarch64::min_sigstack(frame::aarch64::FRAME_LEN)
    );
}

/// A frame has the CPU's own words for the thread's last mistake. On arm64 a frame without one has no record for it at all.
#[test]
fn a_frame_shows_the_last_mistake() {
    let address = Word::from(0x7654_3210_0fed);
    let info = SigInfo::sent(Signal::SIGUSR1, SigCode::USER, Some(Pid::FIRST), Uid(0));

    let regs = sample_x86_regs();
    let chosen = ChosenStack {
        top: regs.rsp.word(),
        switched_to_alt: false,
        alt_base: None,
    };
    let xs = sample_xsave();
    let on_x86 = |fault| {
        let mut buf = vec![0xaa; frame::x86_64::FRAME_LEN];
        assert!(frame::x86_64::write_frame(
            FrameBuf::new(&mut buf),
            &frame::x86_64::FrameData {
                places: frame::x86_64::frame_below(chosen).unwrap(),
                restorer: Word::ZERO,
                regs: &regs,
                stack: SigStack::NONE,
                mask: SignalSet::EMPTY,
                info: &info,
                fault,
                vectors: &xs,
            },
        ));
        // `err`, `trapno`, `oldmask` and `cr2`.
        let words: [Word; 4] = Cursor::starting(&buf, 200).unwrap().take().unwrap();
        [words[0], words[1], words[3]]
    };
    // A page fault with error code 7.
    let cause = Cause(14 << 32 | 7);
    assert_eq!(
        on_x86(LastFault { cause, address }),
        [Word::from(7_u64), Word::from(14_u64), address]
    );
    assert_eq!(on_x86(LastFault::NONE), [Word::ZERO; 3], "it has made none");

    let regs = sample_arm64_regs();
    let vecs = sample_arm64_vectors();
    let on_arm64 = |fault| {
        let mut buf = vec![0xaa; frame::aarch64::FRAME_LEN];
        assert!(frame::aarch64::write_frame(
            FrameBuf::new(&mut buf),
            &frame::aarch64::FrameData {
                regs: &regs,
                stack: SigStack::NONE,
                mask: SignalSet::EMPTY,
                info: &info,
                fault,
                vectors: &vecs,
                fpcr: RegVal::ZERO,
                fpsr: RegVal::ZERO,
            },
        ));
        let uc = FrameView::new(&buf[128..128 + frame::aarch64::UCONTEXT_LEN]);
        assert!(
            frame::aarch64::validate_ucontext(uc).is_ok(),
            "a handler returns with it"
        );
        let address: Word = Cursor::starting(&buf, 304).unwrap().take().unwrap();
        // Behind the vectors: a name, a length, and the syndrome.
        let record: [u32; 2] = Cursor::starting(&buf, 1120).unwrap().take().unwrap();
        let syndrome: Word = Cursor::starting(&buf, 1128).unwrap().take().unwrap();
        (address, record, syndrome)
    };
    let cause = Cause(0x9200_004f);
    assert_eq!(
        on_arm64(LastFault { cause, address }),
        (address, [0x4553_5201, 16], Word::from(0x9200_004f_u64))
    );
    assert_eq!(
        on_arm64(LastFault::NONE),
        (Word::ZERO, [0, 0], Word::ZERO),
        "it has made none"
    );
}

use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "bad_frames",
    &[
        Facts {
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some(
                "each CPU checks its own frame fields, reports its own SIGSEGV code on bad rt_sigreturn, and arm64 Linux 7.0 allows altstack underflow into writable pages below ss_sp",
            ),
            ..Facts::of(Case::plain("bad_frames"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "whether the first frame exceeds MINSIGSTKSZ depends on host CPU vector extensions (AVX-512/SVE)",
            },
            otherwise_on_arm64: Some(
                "arm64 MINSIGSTKSZ (5120) fits an FPSIMD frame while x86-64 MINSIGSTKSZ (2048) is smaller than an AVX-512 frame",
            ),
            ..Facts::of(Case {
                name: "bad_frames-first",
                args: &["first"],
                ..Case::plain("bad_frames")
            })
        },
    ],
);

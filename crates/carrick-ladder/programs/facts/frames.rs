use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "frames",
    &[
        Facts {
            due: Due::With(Slice(5)),
            otherwise_on_arm64: Some(
                "the frame layout, its registers, and its floating point state belong to each CPU",
            ),
            ..Facts::of(Case::plain("frames"))
        },
        Facts {
            due: Due::Later {
                slice: Slice(5),
                until: Until::AProgramNeedsIt,
                why: "carrick exposes a fixed CPU feature set (x87/SSE/AVX on x86-64, FPSIMD on arm64), so AT_MINSIGSTKSZ and extended frame sizes can differ from a host with AVX-512 or SVE",
            },
            otherwise_on_arm64: Some(
                "AT_MINSIGSTKSZ and the signal frame layout sizes belong to each CPU",
            ),
            ..Facts::of(Case {
                name: "frames-sizes",
                args: &["sizes"],
                ..Case::plain("frames")
            })
        },
    ],
);

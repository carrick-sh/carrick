use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "play",
    &[Facts {
        otherwise_on_arm64: Some(
            "arm64 has no pipe, dup2 or poll, so its generated sequences differ from x86-64",
        ),
        stumbles: Stumbles::AtNight(
            "it forks 80 children for its 80 seeds, and stumbling it pushed checks (-p carrick-ladder) over its 20-minute limit",
        ),
        after: After::ends(
            &[exits(0), exits(1), exits(10)],
            "it exits 1 when a required call such as fork or mmap fails, and 10 when dup3 for the trace descriptor fails",
        ),
        otherwise_on_linux: &[OlderLinux {
            version: OlderLinuxVersion::new(6, 12),
            archs: &[TargetArch::X86_64],
            why: "after a write into a pipe answers EFAULT, Linux 6.12 leaves an empty slot behind (docs/linux.md); Linux 7.0 doesn't",
        }],
        ..Facts::of(Case {
            input: Input::Sequences {
                first: 1,
                count: 80,
            },
            ..Case::plain("play")
        })
    }],
);

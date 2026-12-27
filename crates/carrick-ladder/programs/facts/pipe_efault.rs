use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "pipe_efault",
    &[Facts {
        after: After::ends(
            &[exits(0), exits(1), exits(2), exits(3), exits(4)],
            "it prints what ppoll, F_SETPIPE_SZ and write(4097) answer after an EFAULT write",
        ),
        otherwise_on_linux: &[OlderLinux {
            version: OlderLinuxVersion::new(6, 12),
            archs: &[TargetArch::X86_64],
            why: "after a write into a pipe answers EFAULT, Linux 6.12 leaves an empty slot behind (docs/linux.md); Linux 7.0 doesn't",
        }],
        ..Facts::of(Case::plain("pipe_efault"))
    }],
);

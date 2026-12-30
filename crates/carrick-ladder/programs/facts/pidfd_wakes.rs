use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "pidfd_wakes",
    &[Facts {
        due: Due::AlreadyIn(Slice(5)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        otherwise_on_linux: &[OlderLinux {
            version: OlderLinuxVersion::new(6, 12),
            archs: &[TargetArch::X86_64],
            why: "pidfd_open for a thread that isn't the first, without PIDFD_THREAD, is EINVAL on Linux 6.12 and ENOENT on Linux 7.0",
        }],
        ..Facts::of(Case::plain("pidfd_wakes"))
    }],
);

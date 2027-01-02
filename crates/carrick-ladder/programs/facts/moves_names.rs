use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "moves_names",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::WithMounts(
            &[Mounted::new("/a/sub/m", Mib(1)), Mounted::new("/a", Mib(1))],
            "it gives files and folders other names in a tree in memory, with a second mount inside it",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        otherwise_on_arm64: Some("it also asks by the oldest call, which only x86-64 has"),
        otherwise_on_linux: &[OlderLinux {
            version: OlderLinuxVersion::new(6, 12),
            archs: &[TargetArch::X86_64],
            why: "a slash behind the folder that a file is in comes before that it isn't empty",
        }],
        ..Facts::of(Case::plain("moves_names"))
    }],
);

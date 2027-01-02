use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "names_together",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::WithMounts(
            &[Mounted::new("/a", Mib(1))],
            "it asks about names in a tree in memory",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        otherwise_on_linux: &[OlderLinux {
            version: OlderLinuxVersion::new(6, 12),
            archs: &[TargetArch::X86_64],
            why: "a slash behind a file, or behind the folder that it goes onto, comes before that this folder isn't empty",
        }],
        ..Facts::of(Case::plain("names_together"))
    }],
);

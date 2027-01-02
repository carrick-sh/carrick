use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "it says what each call has answered, and goes on",
);
/// Which mistake comes first if the name and the file are both wrong.
const ON_LINUX_6_12: &[OlderLinux] = &[OlderLinux {
    version: OlderLinuxVersion::new(6, 12),
    archs: &[TargetArch::X86_64],
    why: "Linux 6.12 says that a descriptor or a file is wrong before it looks at a wrong name or flag; Linux 7.0 looks at those first",
}];
pub const PROGRAM: Program = Program::manual(
    "file_attributes",
    &[
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: Some(Container::WithMounts(
                &[Mounted::new("/a", Mib(1))],
                "it asks what a tree in memory does with attributes, and how it counts them",
            )),
            after: AFTER,
            otherwise_on_linux: ON_LINUX_6_12,
            ..Facts::of(Case::plain("file_attributes"))
        },
        Facts {
            due: Due::With(Slice(6)),
            container: Some(Container::WithARootToWrite(
                "it makes files with attributes in its own folder on the container's root",
            )),
            after: AFTER,
            otherwise_on_linux: ON_LINUX_6_12,
            ..Facts::of(Case {
                name: "file_attributes-root",
                args: &["root"],
                ..Case::plain("file_attributes")
            })
        },
        Facts {
            due: Due::AlreadyIn(Slice(6)),
            container: Some(Container::WithMounts(
                &[Mounted::new("/a", Mib(1))],
                "it asks which capabilities a file may have in a tree in memory",
            )),
            after: AFTER,
            ..Facts::of(Case {
                name: "file_attributes-capability",
                args: &["capability"],
                ..Case::plain("file_attributes")
            })
        },
        Facts {
            due: Due::With(Slice(7)),
            container: Some(Container::WithMounts(
                &[Mounted::new("/a", Mib(1))],
                "it asks what takes a file's capabilities away in a tree in memory",
            )),
            after: AFTER,
            ..Facts::of(Case {
                name: "file_attributes-capability-goes",
                args: &["capability-goes"],
                ..Case::plain("file_attributes")
            })
        },
        Facts {
            due: Due::With(Slice(7)),
            container: Some(Container::WithMounts(
                &[Mounted::new("/a", Mib(1))],
                "its child becomes another user, and asks who may set and read attributes in a tree in memory",
            )),
            after: AFTER,
            ..Facts::of(Case {
                name: "file_attributes-another-user",
                args: &["another-user"],
                ..Case::plain("file_attributes")
            })
        },
    ],
);

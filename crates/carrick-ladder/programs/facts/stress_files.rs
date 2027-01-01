use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "whoever is refused memory says so and ends with 1. But if a process is killed as it runs a new program, it may have been refused that",
);

const fn facts(name: &'static str, args: &'static [&'static str]) -> Facts {
    Facts {
        due: Due::With(Slice(6)),
        after: AFTER,
        ..Facts::of(Case {
            name,
            args,
            brings: &["stress_files"],
            ..Case::plain("stress_files")
        })
    }
}

/// The cases are short, and say that real Linux never answers otherwise than the program knows.
pub const PROGRAM: Program = Program::manual(
    "stress_files",
    &[
        // Only to find out what a cut leaves on a disk.
        Facts {
            container: Some(Container::WithARootToWrite(
                "it plays in a folder on its root",
            )),
            ..facts(
                "stress_files-cuts",
                &["1", "210", "16", "heard", "/tmp", "F7"],
            )
        },
    ],
);

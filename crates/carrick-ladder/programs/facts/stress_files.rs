use crate::facts::*;

const AFTER: Option<After> = After::ends(
    &[exits(0), exits(1)],
    "whoever is refused memory says so and ends with 1. But if a process is killed as it runs a new program, it may have been refused that",
);

/// All but `F8`, which wants a small tree for itself.
const NAMES: [&str; 8] = ["F1", "F2", "F3", "F4", "F5", "F6", "F7", "F9"];
/// Fourteen rounds, so that each kind of `F5` and `F7` comes, and the others several times.
const fn plays(folder: &'static str, word: &'static str) -> [&'static str; 14] {
    let [f1, f2, f3, f4, f5, f6, f7, f9] = NAMES;
    [
        "1", "14", "8", "heard", word, folder, f1, f2, f3, f4, f5, f6, f7, f9,
    ]
}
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
        // `F9` runs programs from there, and Docker's `/dev/shm` lets none run.
        Facts {
            container: Some(Container::WithMounts(
                &[Mounted::new("/plays", Mib(64)).may_run()],
                "it plays in a tree in memory from which programs may run",
            )),
            ..facts("stress_files", &plays("/plays", "alone"))
        },
        // `disk` lets Linux 7.0 off, which may leave a page behind a cut. Carrick never may. So once it can play this, `tests/stress.rs` has to play
        // `F7` on the root without that word.
        Facts {
            container: Some(Container::WithARootToWrite(
                "it plays the same in a folder on its root",
            )),
            ..facts("stress_files-root", &plays("/tmp", "disk"))
        },
        Facts {
            container: Some(Container::WithMounts(
                &[Mounted::new("/small", Mib(8))],
                "it fills a tree until there is no room",
            )),
            ..facts(
                "stress_files-full",
                &["1", "8", "3", "heard", "/small", "F8", "alone"],
            )
        },
    ],
);

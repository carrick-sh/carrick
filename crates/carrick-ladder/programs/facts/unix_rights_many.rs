use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "unix_rights_many",
    &[Facts {
        // It becomes another user, or the files of others on the machine would count too, and there is none in carrick yet. Until then
        // `a_container_has_only_so_many_files_on_their_way` in `carrick-guest-linux` holds what carrick says.
        due: Due::With(Slice(7)),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("unix_rights_many"))
    }],
);

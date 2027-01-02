use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "filesystems",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::Otherwise(
            "it opens /proc/filesystems for writing. Docker's /proc allows that (write returns EIO), and the one that `on-linux` mounts is for reading only: EROFS",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on",
        ),
        ..Facts::of(Case::plain("filesystems"))
    }],
);

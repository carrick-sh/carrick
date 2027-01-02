use crate::facts::*;

pub const PROGRAM: Program = Program::manual(
    "device_zeros",
    &[Facts {
        due: Due::AlreadyIn(Slice(6)),
        container: Some(Container::Otherwise(
            "it maps `/dev/zero`, and only Docker puts that into `/dev`",
        )),
        after: After::ends(
            &[exits(0), exits(1)],
            "it says what each call has answered, and goes on. Without the device, a child or a mapping it gives up",
        ),
        ..Facts::of(Case::plain("device_zeros"))
    }],
);

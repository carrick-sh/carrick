use crate::facts::*;

pub const PROGRAM: Program = Program::old(
    "std",
    "pidnsroot",
    &[Facts {
        otherwise_in_a_child: Some("process 1 has no parent, and it asks for that"),
        container: Some(Container::Otherwise(
            "as a child it asks whether its parent is process 1",
        )),
        ..Facts::of(Case::plain("pidnsroot"))
    }],
);

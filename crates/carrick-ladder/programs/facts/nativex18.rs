use crate::facts::*;

pub const PROGRAM: Program = Program {
    only_on_arm64: Some("it asks about registers that no other CPU has"),
    ..Program::old("std", "nativex18", &[Facts::of(Case::plain("nativex18"))])
};

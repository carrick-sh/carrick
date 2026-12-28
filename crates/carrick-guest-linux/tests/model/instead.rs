//! What the library's own files take from their crate, for the models that run them.

/// As in `carrick_wire`, but the mistakes are in the library's own list.
macro_rules! wrong {
    ($name:ident) => {
        carrick_wire::planted()
            == carrick_wire::mistake_number(concat!("carrick_guest_linux::", stringify!($name)))
    };
}
/// They need a fake CPU.
macro_rules! tests_beside {
    () => {};
}
/// One at a time, so that others come in between.
macro_rules! fewer_in_the_model {
    ($how_many:expr) => {
        if $how_many > 1 { 1 } else { $how_many }
    };
}
pub(crate) use {fewer_in_the_model, tests_beside, wrong};

//! The rules of a tree that only a few orders break. Each scenario takes all orders of what it lets meet, or those with a few forced switches: its line
//! says which. The CPUs and the scheduler are those of the core's models: [`carrick_kernel::model`].
//!
//! | Meeting | Where |
//! |---|---|
//! | names of a tree in memory: a rename beside another one, a look, a list and a remove, before their code (#5439, plan 2) | `trees.rs`, and the sketch in `names.rs` |
//!
//! `src/mistakes.rs` says what each scenario must notice.

/// As in `carrick_wire`, but the mistakes are in the library's own list.
macro_rules! wrong {
    ($name:ident) => {
        carrick_wire::planted()
            == carrick_wire::mistake_number(concat!("carrick_files::", stringify!($name)))
    };
}

mod names;
mod trees;

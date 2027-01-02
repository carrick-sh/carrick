//! The rules of a tree that only a few orders break. Each scenario takes all orders of what it lets meet, or those with a few forced switches: its line
//! says which. The CPUs and the scheduler are those of the core's models: [`carrick_kernel::model`].
//!
//! | Meeting | Where |
//! |---|---|
//! | names of a tree in memory: a rename beside another one, a look, a list and a remove (#5439, plan 2) | `trees.rs` |
//! | attributes of a file in memory: two who set one at once, and whoever reads it meanwhile (#5819, plan of 6.7) | `trees.rs` |
//! | a container's root, a layer over an image (#5819, plan of 6.6): who keeps a file, and who may not | `a_file_is_kept.rs` |
//! | folders of the image that go, come again and move, whoever works in one that goes, and lists | `a_folder_over_another.rs` |
//! | the first write to a file of the image, and cuts | `a_first_write.rs` |
//!
//! **`trees.rs` runs the library's own code:** `names.rs` and `attributes.rs` are compiled in here by their paths, with names of one letter.
//!
//! **Of a container's root, what is built runs as it is:** `over.rs` comes in by its path too, and `real.rs` puts it over a small image. That's for making,
//! removing, lists, rights, second names, writes, and who keeps a file. Renames still run in the sketch in `layers.rs`, which goes as the code comes.
//!
//! `src/mistakes.rs` says what each scenario must notice.

mod instead {
    /// As in `carrick_wire`, but the mistakes are in the library's own list.
    macro_rules! wrong {
        ($name:ident) => {
            carrick_wire::planted()
                == carrick_wire::mistake_number(concat!("carrick_files::", stringify!($name)))
        };
    }
    pub(crate) use wrong;
}
use instead::wrong;

mod a_file_is_kept;
mod a_first_write;
mod a_folder_over_another;
#[path = "../../src/attributes.rs"]
#[expect(dead_code, reason = "the tree around it uses the rest")]
mod attributes;
mod layers;
mod machine;
#[path = "../../src/names.rs"]
#[expect(dead_code, reason = "the tree around it uses the rest")]
mod names;
#[path = "../../src/over.rs"]
#[expect(dead_code, reason = "the layer around it uses the rest")]
mod over;
mod real;
mod trees;
// What that file takes from its crate.
use carrick_files::*;

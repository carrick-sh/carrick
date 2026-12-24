//! What several of slice 5's programs need. It isn't in the library, because each change there gives every other program new
//! bytes, and then their records count no more.
#![allow(dead_code, unused_imports, reason = "no program needs all of it")]

pub use conformance_probes::{errno, must};

mod faults;
pub mod first;
mod signals;
pub use faults::*;
pub use signals::*;

//! Lock order, and the one way to wait.
//!
//! Everything is generic over a [`Platform`], so the model checker, hosted tests and the kernel
//! run the same source.
#![no_std]
#![expect(dead_code, unused_variables, reason = "the bodies are still `todo!()`")]

mod gate;
mod level;
mod lock;
mod platform;
mod word;

pub use gate::*;
pub use level::*;
pub use lock::*;
pub use platform::*;
pub use word::*;

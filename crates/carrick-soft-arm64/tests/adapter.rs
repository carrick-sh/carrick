//! The soft CPU as a backend: what `carrick-hvf` has to do, it has to do too.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]

#[path = "../../carrick-hvf/tests/hvf.rs"]
mod hvf;

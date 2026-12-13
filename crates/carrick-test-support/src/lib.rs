//! Shared helpers for carrick integration and CLI tests.
//!
//! carrick boots a guest from a container-style rootfs assembled out of OCI
//! layers — each layer a gzipped tar. The end-to-end tests (`carrick-cli`'s
//! `cli.rs`, `carrick-runtime`'s integration suites) need to synthesise those
//! layers in-memory rather than ship binary fixtures on disk: a one-file
//! `etc/motd`, a directory tree, a symlink graph. This crate provides the tar+gzip
//! builders that do that — [`gzip_tar`] (files at mode 0644), [`gzip_tar_with_modes`]
//! (explicit per-file modes, for the chmod/exec-bit cases), and
//! [`gzip_tar_with_links`] (files plus symlinks, for the path-resolution tests).
//!
//! [`TestEl1Region`] provides aligned backing for VM-free tests that address
//! cache-line-aligned ABI records in a synthetic EL1 region.
//!
//! [`ZeroedPages`] and [`ZeroedBox`] provide large zeroed, page-aligned
//! backing (carrier regions, IPC directories) that commits only the pages a
//! test touches and unmaps them on drop.
//!
//! [`GuestUserBuffer`] provides guest user memory, below the user ceiling on
//! every host, for hosted kernel tests that pass user pointers; its
//! [`assert_guest_args`] check catches a host pointer posing as one.
//!
//! It is a separate crate, rather than a `#[cfg(test)]` module, for one reason:
//! the same fixture builders are consumed from MULTIPLE crates' test targets
//! (`carrick-cli/tests/cli.rs`, `carrick-runtime/tests/...`), and a test-only
//! module can't be shared across crate boundaries. Pulling them here also keeps
//! the dev-dependencies they need (`tar`, `flate2`) out of the production crates'
//! graphs. Because it is test-only support, `clippy::unwrap_used` is allowed
//! crate-wide — these helpers run only in tests, where a panic IS the failure
//! report and propagating a `Result` would only add noise.

#![allow(clippy::unwrap_used)]

use flate2::Compression;
use flate2::write::GzEncoder;
use std::io::Write;
use std::path::Path;
use std::process::Command;

mod el1_region;
pub mod executable;
mod host_globals;
pub use el1_region::TestEl1Region;
pub use host_globals::{HostGlobalsLease, PublishedEl1Region, SharedHostGlobals};
pub mod guest_user;
pub mod kvm_host;
pub use carrick_zeroed_pages::{ZeroedBox, ZeroedPages};
pub use guest_user::{GuestUserBuffer, GuestUserValue, assert_guest_args, user_arg};

/// Build the compiler command for a trusted static guest fixture. Callers
/// choose how to bound and collect it for their test runner.
pub fn static_fixture_cc_command(source: &Path, binary: &Path) -> Command {
    let mut command = Command::new("cc");
    command
        .args(["-nostdlib", "-static", "-no-pie", "-o"])
        .arg(binary)
        .arg(source);
    command
}

pub fn gzip_tar<const N: usize>(files: [(&str, &[u8]); N]) -> Vec<u8> {
    gzip_tar_with_modes(files.map(|(path, contents)| (path, contents, 0o644)))
}

pub fn gzip_tar_with_modes<const N: usize>(files: [(&str, &[u8], u32); N]) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for (path, contents, mode) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(mode);
            header.set_cksum();
            builder.append_data(&mut header, path, contents).unwrap();
        }
        builder.finish().unwrap();
    }

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar_bytes).unwrap();
    encoder.finish().unwrap()
}

pub fn gzip_tar_with_links<const N: usize, const M: usize>(
    files: [(&str, &[u8]); N],
    links: [(&str, &str); M],
) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for (path, contents) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, path, contents).unwrap();
        }
        for (path, target) in links {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_cksum();
            builder.append_link(&mut header, path, target).unwrap();
        }
        builder.finish().unwrap();
    }

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar_bytes).unwrap();
    encoder.finish().unwrap()
}

#[cfg(target_os = "linux")]
pub mod report_watch;

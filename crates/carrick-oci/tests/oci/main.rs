//! Pulls from a registry of our own, and what the store does with that.
#[path = "../registry/mod.rs"]
#[expect(dead_code, reason = "the test of the memory uses the rest of it")]
mod registry;

/// Reads a packed file, as the tests of the packer do.
#[path = "../../../carrick-linux/tests/reader/mod.rs"]
#[expect(dead_code, reason = "the packer's tests use the rest of it")]
mod reader;

mod archive;
mod docker;
mod hostile;
mod kill;
mod locks;
mod other;
mod packed;
mod pull;
mod random;
mod real;
mod rules;
mod secure;
mod store;
mod tree;

use carrick_oci::{Error, Image, Limits, Platform, Reference, Step, Store};
use registry::Registry;
use std::{io::Read, ops::ControlFlow};

const CPU: Platform = Platform::Arm64;

fn on(_: Step<'_>) -> ControlFlow<()> {
    ControlFlow::Continue(())
}
fn name(registry: &Registry, rest: &str) -> Reference {
    registry.name(rest).parse().unwrap()
}
fn pull<'a>(store: &'a Store, registry: &Registry, rest: &str) -> Result<Image<'a>, Error> {
    store.pull(&name(registry, rest), CPU, &Limits::default(), &mut on)
}
/// What is in an image's layers, the lowest one first.
fn contents(image: &Image<'_>) -> Vec<String> {
    let layers = image.layers().iter().map(|layer| {
        let mut text = String::new();
        layer.open().unwrap().read_to_string(&mut text).unwrap();
        text
    });
    layers.collect()
}
/// The image that has this name here, and all that is in it.
fn there(store: &Store, registry: &Registry, rest: &str) -> Option<Vec<String>> {
    let image = store.image(&name(registry, rest), CPU);
    let image = image.expect("an image that is there is whole");
    image.as_ref().map(contents)
}

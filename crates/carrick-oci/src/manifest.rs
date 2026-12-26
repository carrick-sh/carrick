//! What a registry says about an image, read with suspicion.
use crate::{Digest, Error, Limits, Platform, error::excerpt};
use carrick_wire::wrong;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

/// How a layer's tar is packed. The store keeps it as it came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Packed {
    /// Not at all: the file is the tar.
    Plain,
    /// RFC 1952.
    Gzip,
    /// RFC 8878.
    Zstd,
}

/// A blob that a manifest names. Its size is only what the manifest says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Blob {
    pub(crate) digest: Digest,
    pub(crate) size: u64,
}

/// What an image is made of.
#[derive(Debug)]
pub(crate) struct Manifest {
    pub(crate) settings: Blob,
    /// The lowest one first. One layer may be in here twice.
    pub(crate) layers: Vec<(Blob, Packed)>,
}

/// An answer to "what is this?": the image itself, or one image for each kind of CPU.
#[derive(Debug)]
pub(crate) enum Document {
    One(Manifest),
    Each(Vec<ForOne>),
}

#[derive(Debug, Deserialize)]
pub(crate) struct ForOne {
    pub(crate) digest: Digest,
    pub(crate) platform: Option<ForPlatform>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ForPlatform {
    pub(crate) os: String,
    pub(crate) architecture: String,
    pub(crate) variant: Option<String>,
}

const INDEX: [&str; 2] = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
];
const MANIFEST: [&str; 2] = [
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];
/// What we ask a registry for.
pub(crate) fn kinds() -> String {
    [MANIFEST, INDEX].concat().join(", ")
}
const SETTINGS: [&str; 2] = [
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
];

/// The JSON of either kind.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Raw {
    media_type: Option<String>,
    manifests: Option<Vec<ForOne>>,
    config: Option<RawBlob>,
    layers: Option<Vec<RawBlob>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBlob {
    media_type: String,
    digest: Digest,
    size: u64,
}

impl RawBlob {
    fn blob(self) -> Blob {
        Blob {
            digest: self.digest,
            size: self.size,
        }
    }
}

impl Document {
    /// The bytes decide what this is, and never the header that came with them: only the bytes have a digest.
    pub(crate) fn read(bytes: &[u8], limits: &Limits) -> Result<Document, Error> {
        let no = |why: String| Error::NotAnImage(why);
        let raw: Raw =
            serde_json::from_slice(bytes).map_err(|why| no(excerpt(&why.to_string())))?;
        let says = |kinds: [&str; 2]| {
            raw.media_type
                .as_deref()
                .is_none_or(|it| kinds.contains(&it))
        };
        // One that is both would be another image for the next reader.
        match (raw.manifests, raw.config, raw.layers) {
            (Some(all), None, None) if says(INDEX) => Ok(Document::Each(all)),
            (None, Some(settings), Some(layers)) if says(MANIFEST) => {
                Manifest::read(settings, layers, limits).map(Document::One)
            }
            _ => Err(no("it is neither one image nor a list of them".into())),
        }
    }
}

impl Manifest {
    fn read(settings: RawBlob, layers: Vec<RawBlob>, limits: &Limits) -> Result<Manifest, Error> {
        let kind = settings.media_type.as_str();
        if !SETTINGS.contains(&kind) {
            let kind = excerpt(kind);
            return Err(Error::NotAnImage(format!("its settings are {kind:?}")));
        }
        if settings.size > Limits::DOCUMENT {
            return Err(Error::TooBig {
                what: "the file with the image's settings",
                most: Limits::DOCUMENT,
            });
        }
        if layers.len() > limits.layers && !wrong!(AnyNumberOfLayers) {
            return Err(Error::TooManyLayers {
                got: layers.len(),
                most: limits.layers,
            });
        }
        let layers = layers.into_iter().map(|layer| {
            let packed = packed(&layer.media_type)?;
            Ok((layer.blob(), packed))
        });
        let manifest = Manifest {
            settings: settings.blob(),
            layers: layers.collect::<Result<_, Error>>()?,
        };
        if manifest.size().is_none_or(|all| all > limits.image) && !wrong!(ImageOfAnySize) {
            return Err(Error::TooBig {
                what: "the image",
                most: limits.image,
            });
        }
        let sizes: BTreeSet<_> = manifest.blobs().map(|it| (&it.digest, it.size)).collect();
        let blobs: BTreeSet<_> = sizes.iter().map(|(digest, _)| digest).collect();
        if sizes.len() != blobs.len() && !wrong!(ReadsLoosely) {
            let why = "it says two sizes for one blob".into();
            return Err(Error::NotAnImage(why));
        }
        Ok(manifest)
    }
    /// All that has to be there, each once.
    pub(crate) fn blobs(&self) -> impl Iterator<Item = &Blob> {
        [&self.settings]
            .into_iter()
            .chain(self.layers.iter().map(|(blob, _)| blob))
    }
    /// How many bytes that is on disk. `None` if no disk has so many.
    pub(crate) fn size(&self) -> Option<u64> {
        let each: BTreeMap<_, _> = self.blobs().map(|it| (&it.digest, it.size)).collect();
        each.into_values().try_fold(0u64, u64::checked_add)
    }
}

fn packed(kind: &str) -> Result<Packed, Error> {
    match kind {
        "application/vnd.oci.image.layer.v1.tar"
        | "application/vnd.docker.image.rootfs.diff.tar" => Ok(Packed::Plain),
        "application/vnd.oci.image.layer.v1.tar+gzip"
        | "application/vnd.docker.image.rootfs.diff.tar.gzip" => Ok(Packed::Gzip),
        "application/vnd.oci.image.layer.v1.tar+zstd"
        | "application/vnd.docker.image.rootfs.diff.tar.zstd"
            if !wrong!(NoZstd) =>
        {
            Ok(Packed::Zstd)
        }
        other => {
            let other = excerpt(other);
            Err(Error::NotAnImage(format!(
                "it has a layer that is {other:?}"
            )))
        }
    }
}

/// The image for this CPU, from a list of images.
pub(crate) fn choose(all: &[ForOne], platform: Platform) -> Result<&Digest, Error> {
    let known = || all.iter().filter_map(|one| one.platform.as_ref());
    let ours = |one: &&ForOne| one.platform.as_ref().is_some_and(|it| platform.takes(it));
    all.iter().find(ours).map(|one| &one.digest).ok_or_else(|| {
        let has = known().map(|it| {
            let variant = it.variant.iter().map(|it| format!("/{it}"));
            format!(
                "{}/{}{}",
                it.os,
                it.architecture,
                variant.collect::<String>()
            )
        });
        Error::NotForThisCpu {
            wanted: platform,
            has: excerpt(&has.collect::<Vec<_>>().join(", ")),
        }
    })
}

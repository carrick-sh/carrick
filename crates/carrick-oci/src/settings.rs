//! What an image says about how to run its program.
use crate::{Digest, Error, Platform, error::excerpt, manifest::ForPlatform};
use carrick_wire::wrong;
use serde::Deserialize;

/// How the image's own program is started. Whoever starts a container may say otherwise.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Settings {
    /// What always runs. The command is added to it.
    #[serde(deserialize_with = "or_none")]
    pub entrypoint: Vec<String>,
    /// What runs, or what the entrypoint gets, unless the user says something else.
    #[serde(rename = "Cmd", deserialize_with = "or_none")]
    pub command: Vec<String>,
    /// As `NAME=value`.
    #[serde(deserialize_with = "or_none")]
    pub env: Vec<String>,
    /// Empty is `/`.
    #[serde(deserialize_with = "or_none")]
    pub working_dir: String,
    /// A name or a number, and perhaps `:` and a group. Empty is root.
    #[serde(deserialize_with = "or_none")]
    pub user: String,
    /// The signal that asks the program to end, such as `SIGQUIT`. Empty is `SIGTERM`.
    #[serde(deserialize_with = "or_none")]
    pub stop_signal: String,
}

/// Docker writes `null` for what isn't there.
fn or_none<'de, D, T>(from: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::deserialize(from)?.unwrap_or_default())
}

/// The whole file. Its digest is in the manifest.
#[derive(Deserialize)]
struct Raw {
    #[serde(flatten)]
    platform: ForPlatform,
    #[serde(default, deserialize_with = "or_none")]
    config: Settings,
    rootfs: RootFs,
}

#[derive(Deserialize)]
struct RootFs {
    diff_ids: Vec<Digest>,
}

/// The settings, and the digest of each layer's tar once it is unpacked.
///
/// A file that makes no sense is an error, and never an image without settings: its digest fits, so this is what
/// its maker has written.
pub(crate) fn read(
    bytes: &[u8],
    platform: Platform,
    layers: usize,
) -> Result<(Settings, Vec<Digest>), Error> {
    let raw: Raw = serde_json::from_slice(bytes)
        .map_err(|why| Error::NotAnImage(format!("its settings: {}", excerpt(&why.to_string()))))?;
    // A name without a list of images says only here which CPU it is for.
    if !platform.takes(&raw.platform) && !wrong!(AnyCpuWillDo) {
        let ForPlatform {
            os, architecture, ..
        } = raw.platform;
        return Err(Error::NotForThisCpu {
            wanted: platform,
            has: excerpt(&format!("{os}/{architecture}")),
        });
    }
    let unpacked = raw.rootfs.diff_ids;
    if unpacked.len() != layers {
        let settings = unpacked.len();
        return Err(Error::NotAnImage(format!(
            "it has {layers} layers, and its settings know of {settings}"
        )));
    }
    Ok((raw.config, unpacked))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(config: &str) -> Result<Settings, Error> {
        let raw = r#"{"os": "linux", "architecture": "arm64", "config": "#;
        let all = format!("{raw}{config}, \"rootfs\": {{\"diff_ids\": []}}}}");
        read(all.as_bytes(), Platform::Arm64, 0).map(|it| it.0)
    }

    #[test]
    fn settings_are_read_as_docker_writes_them() {
        let all = r#"{
            "User": "nobody", "ExposedPorts": {"80/tcp": {}}, "Env": ["PATH=/usr/bin", "MY_VAR=value"],
            "Entrypoint": ["/init"], "Cmd": ["--arg"], "WorkingDir": "/opt/app",
            "Labels": {"maintainer": "test@example.com"}, "StopSignal": "SIGQUIT"
        }"#;
        let words = |all: &[&str]| all.iter().map(|&it| it.to_owned()).collect::<Vec<_>>();
        let wanted = Settings {
            entrypoint: words(&["/init"]),
            command: words(&["--arg"]),
            env: words(&["PATH=/usr/bin", "MY_VAR=value"]),
            working_dir: "/opt/app".into(),
            user: "nobody".into(),
            stop_signal: "SIGQUIT".into(),
        };
        assert_eq!(of(all).unwrap(), wanted);
        let nothing =
            r#"{"Cmd": null, "Entrypoint": null, "Env": null, "StopSignal": null, "User": null}"#;
        for nothing in ["null", "{}", nothing] {
            assert_eq!(of(nothing).unwrap(), Settings::default(), "{nothing}");
        }
    }

    /// The old carrick took an image without any settings for this, and started the wrong program.
    #[test]
    fn settings_that_make_no_sense_are_an_error() {
        for bad in [r#"{"Cmd": "sh"}"#, r#"{"Env": [1]}"#, "[1]", "{"] {
            let why = of(bad).unwrap_err();
            assert!(matches!(why, Error::NotAnImage(_)), "{bad}: {why}");
        }
        let two = r#"{"os": "linux", "architecture": "arm64", "rootfs": {"diff_ids": []}}"#;
        let why = read(two.as_bytes(), Platform::Arm64, 2).unwrap_err();
        assert!(why.to_string().contains("has 2 layers"), "{why}");
    }
}

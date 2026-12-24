//! What to run in an image.
use crate::{Image, payload};
use carrick::LaunchSpec;
use carrick_linux_abi::{Features, First, LINUX};
use carrick_wire::wrong;
use std::ffi::{CStr, CString};

/// A command, and the image that it finds its files in.
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use carrick::LaunchSpec;
/// use carrick_linux::{Container, Image};
///
/// let echo = Container::new(Image::pack("rootfs")?).command(["/bin/echo", "hello"]);
/// let launch = LaunchSpec::from(echo);
/// # Ok(())
/// # }
/// ```
///
/// **It doesn't start yet.** The kernel gets the image and the command, but it can't read a program from an image yet. So the
/// launch fails with [`StartError::BadProgram`](carrick::StartError::BadProgram). [`Program`](crate::Program) starts one that
/// comes with the launch.
#[derive(Clone, Debug)]
pub struct Container {
    /// All that the program can see of files.
    pub image: Image,
    /// The first is the program, as with Docker: a path, or a name that is looked for in `PATH`. Without any, nothing starts.
    pub args: Vec<CString>,
    /// Each is `NAME=value`.
    pub env: Vec<CString>,
    /// Where the program begins. An absolute path.
    pub folder: CString,
    /// What it and all its children have of Linux. If one is off, they see a Linux that was built without it, and none of them
    /// can switch it on again.
    pub features: Features,
}
impl Container {
    /// No command yet, `PATH` as Docker sets it, the folder `/`, and all of Linux that carrick has.
    pub fn new(image: Image) -> Container {
        Container {
            image,
            args: Vec::new(),
            env: vec![PATH.into()],
            folder: c"/".into(),
            features: Features::default(),
        }
    }
    /// The program, and its arguments. If one of them has a zero in it, which no program could get, there is no command, and
    /// the launch is refused.
    #[must_use]
    pub fn command(self, args: impl IntoIterator<Item = impl Into<Vec<u8>>>) -> Container {
        let args = args.into_iter().map(CString::new);
        let args: Result<_, _> = args.collect();
        Container {
            args: args.unwrap_or_default(),
            ..self
        }
    }
}
/// What Docker gives a container whose image doesn't say anything else.
const PATH: &CStr = c"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

impl From<Container> for LaunchSpec {
    fn from(what: Container) -> LaunchSpec {
        // A launch without a command is no payload, so the kernel refuses it.
        let path = what.args.first().map_or(c"", |arg| arg.as_c_str());
        let first = First {
            path,
            folder: &what.folder,
            features: what.features,
        };
        let args = if wrong!(OnlyItsNameGoesAlong) {
            what.args.get(..1).unwrap_or_default()
        } else {
            &what.args
        };
        let payload = payload(&first, args, &what.env, &[]);
        LaunchSpec {
            image: (!wrong!(TheImageStaysAtHome)).then(|| what.image.shared()),
            ..LaunchSpec::new(LINUX, payload.unwrap_or_default())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Packer;
    use carrick_linux_abi::{Feature, Payload};
    use std::sync::Arc;

    fn empty() -> Image {
        Image::of(Packer::new()).expect("an image with nothing in it")
    }
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn a_container_takes_its_image_along() {
        let image = empty();
        let one = Container::new(image.clone()).command(["/bin/echo", "hello"]);
        assert_eq!(one.args, [c"/bin/echo", c"hello"].map(CString::from));
        let launch = LaunchSpec::from(one);
        let file = launch.image.expect("the program's image goes along");
        // So a machine sees that two launches have the same one.
        assert!(Arc::ptr_eq(&file, &image.shared()));
        assert_eq!(launch.personality, LINUX);
    }
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn a_container_says_what_to_run() {
        let off = Features::without([Feature::Sockets, Feature::Internet]).expect("a whole set");
        let one = Container {
            env: vec![c"A=1".into(), c"B=2".into()],
            folder: c"/home/me".into(),
            features: off,
            ..Container::new(empty()).command(["echo", "hello", "you"])
        };
        let first = First {
            path: c"echo",
            folder: c"/home/me",
            features: off,
        };
        let (args, env) = ([c"echo", c"hello", c"you"], [c"A=1", c"B=2"]);
        let mut wanted = vec![0; Payload::len(&first, &args, &env, &[]).expect("it's short")];
        Payload::write(&first, &args, &env, &[], &mut wanted).expect("room");
        let launch = LaunchSpec::from(one);
        assert_eq!(launch.payload, wanted, "what the kernel gets to run");
        // Nobody can start either of them, the first only until the kernel reads programs from an image.
        assert!(Payload::read(&launch.payload).is_none());
        let none = LaunchSpec::from(Container::new(empty()));
        assert!(Payload::read(&none.payload).is_none());
    }
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn a_zero_in_an_argument_is_no_command() {
        let one = Container::new(empty()).command([&b"/bin/echo"[..], b"a\0b"]);
        assert!(one.args.is_empty(), "{:?}", one.args);
    }
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn a_container_begins_as_docker_does() {
        let one = Container::new(empty());
        assert!(one.args.is_empty());
        assert_eq!(one.env, [CString::from(PATH)]);
        assert_eq!(one.folder.as_c_str(), c"/");
        assert_eq!(one.features, Features::default());
    }
}

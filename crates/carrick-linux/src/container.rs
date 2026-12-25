//! What to run in an image.
use crate::Image;
use carrick::LaunchSpec;
use carrick_linux_abi::{Features, First, LINUX, Payload};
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
/// The program is an ELF file for this CPU, or a script whose first line names one. Whatever it needs to run, such as `ld.so`,
/// is in the image too. If its name has no slash, it's looked for in each folder of `PATH`, as Docker does it. If it isn't
/// there, or there is no such folder to begin in, the launch ends with
/// [`StartError::NotFound`](carrick::StartError::NotFound).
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
        // Without a command there is no path, and the kernel refuses that.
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
        let payload = payload(&first, args, &what.env);
        LaunchSpec {
            image: (!wrong!(TheImageStaysAtHome)).then(|| what.image.shared()),
            ..LaunchSpec::new(LINUX, payload.unwrap_or_default())
        }
    }
}

/// `None` if there are 2³² arguments or more, or as many strings in the environment. What the kernel gets then is
/// no payload, so it refuses that.
fn payload(first: &First<'_>, args: &[CString], env: &[CString]) -> Option<Vec<u8>> {
    let args: Vec<&CStr> = args.iter().map(CString::as_c_str).collect();
    let env: Vec<&CStr> = env.iter().map(CString::as_c_str).collect();
    let mut payload = vec![0; Payload::len(first, &args, &env)?];
    Payload::write(first, &args, &env, &mut payload)?;
    Some(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Packer, without};
    use carrick_linux_abi::Feature;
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
    /// What the kernel gets, it can read, and it's what the container asked for.
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn a_launch_takes_its_features_along() {
        for off in [&[][..], &["rseq"], &["internet", "sockets"]] {
            let one = Container {
                features: without(off).expect("a good set"),
                ..Container::new(empty()).command(["/it"])
            };
            let features = one.features;
            let launch = LaunchSpec::from(one);
            let payload = Payload::read(&launch.payload).expect("a payload");
            assert_eq!(payload.first().features, features, "without {off:?}");
        }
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
        let mut wanted = vec![0; Payload::len(&first, &args, &env).expect("it's short")];
        Payload::write(&first, &args, &env, &mut wanted).expect("room");
        let launch = LaunchSpec::from(one);
        assert_eq!(launch.payload, wanted, "what the kernel gets to run");
        assert!(Payload::read(&launch.payload).is_some());
        // Without a command nothing can start.
        let none = LaunchSpec::from(Container::new(empty()));
        let none = Payload::read(&none.payload).expect("a payload");
        assert_eq!((none.first().path, none.args().count()), (c"", 0));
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

//! What to run in an image.
use crate::{
    Image,
    mounts::{BadMount, Memory, Mount, in_order},
};
use carrick::{LaunchSpec, MostThreads};
use carrick_linux_abi::{Features, First, HOST_NAME, LINUX, MountAt, MountList, Payload, RootIs};
use carrick_wire::wrong;
use std::{
    collections::{HashMap, hash_map::Entry},
    error::Error,
    ffi::{CStr, CString},
    fmt,
    num::NonZeroU32,
};

/// How an image wants its own program to be started. An image that `carrick-oci` has packed brings what its author has
/// said. Any other says nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// What always runs, and the arguments that it always gets.
    pub entry_point: Vec<Vec<u8>>,
    /// The program if there is no entry point, or else what the entry point gets behind its own arguments.
    pub args: Vec<Vec<u8>>,
    /// Each is `NAME=value`.
    pub env: Vec<Vec<u8>>,
    /// Where the program begins. Empty is `/`.
    pub folder: Vec<u8>,
    /// Who runs it: a name or a number, and perhaps `:` and a group. Empty is root.
    pub user: Vec<u8>,
}

/// A command, and the image that it finds its files in.
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let machine = carrick::Machine::new(carrick_linux::linux(), std::time::Duration::from_secs(10))?;
/// use carrick_linux::{Container, Image};
///
/// let echo = Container::new(Image::pack("rootfs")?).command(["/bin/echo", "hello"]);
/// let running = machine.run(echo.launch()?)?;
/// # Ok(())
/// # }
/// ```
///
/// The program is an ELF file for this CPU, or a script whose first line names one. Whatever it needs to run, such as `ld.so`,
/// is in the image too. If its name has no slash, it's looked for in each folder of `PATH`, as Docker does it. If it isn't
/// there, the launch ends with [`StartError::NotFound`](carrick::StartError::NotFound).
///
/// The folder to begin in is made if it isn't there. In a [root that nobody can change](Container::read_only) the launch ends with `NotFound` instead.
#[derive(Clone, Debug)]
pub struct Container {
    /// All that the program can see of files.
    pub image: Image,
    /// What always runs, whatever the [command](Container::command) is. `docker run` calls it `--entrypoint`. Most images
    /// have none.
    pub entry_point: Vec<Vec<u8>>,
    /// What comes behind the entry point. The first of all these words is the program, as with Docker: a path, or a name
    /// that is looked for in `PATH`.
    pub args: Vec<Vec<u8>>,
    /// Each is `NAME=value`. If a name is there twice, the last one counts. So whatever you add wins over what the image says.
    ///
    /// Three more come on top, unless one of these has the name: `PATH` as Docker sets it, `HOSTNAME`, and `HOME`, which is
    /// `/root`. An empty `HOME=` counts as none, and a name without a `=` takes the variable away.
    pub env: Vec<Vec<u8>>,
    /// Where the program begins. An absolute path. Empty is `/`.
    pub folder: Vec<u8>,
    /// Who the image wants to run it: a name or a number, and perhaps `:` and a group. Empty is root, and so are `root` and
    /// `0`. **Nobody else can run a program yet**, so [`launch`](Container::launch) refuses any other.
    pub user: Vec<u8>,
    /// What it and all its children have of Linux. If one is off, they see a Linux that was built without it, and none of them
    /// can switch it on again.
    pub features: Features,
    /// What its programs may do with the files of the image: [`read_only`](Container::read_only).
    pub root: RootIs,
    /// What lies over the image: [`mount`](Container::mount) adds one. In whatever order they are here, `/a` never covers `/a/b`.
    pub mounts: Vec<Mount>,
    /// So many threads and processes may it have: [`most_threads`](Container::most_threads). `None` is no limit.
    pub most_threads: Option<MostThreads>,
}
impl Container {
    /// As the image itself wants to be started, with all of Linux that carrick has. An image that says nothing about it has
    /// no command yet, and its program begins in `/`.
    pub fn new(image: Image) -> Container {
        let settings = image.settings();
        Container {
            entry_point: settings.entry_point.clone(),
            args: settings.args.clone(),
            env: settings.env.clone(),
            folder: settings.folder.clone(),
            user: settings.user.clone(),
            features: Features::default(),
            root: RootIs::Writable,
            mounts: Vec::new(),
            most_threads: None,
            image,
        }
    }
    /// The program, and its arguments. If the image has an entry point, that runs, and gets all of these behind its own
    /// arguments. They take the place of the image's own command, as with `docker run`.
    #[must_use]
    pub fn command(self, args: impl IntoIterator<Item = impl Into<Vec<u8>>>) -> Container {
        let args = args.into_iter().map(Into::into).collect();
        let entry_point = match wrong!(TheCommandReplacesAll) {
            false => self.entry_point,
            true => Vec::new(),
        };
        Container {
            entry_point,
            args,
            ..self
        }
    }
    /// Nobody can change its root then, as with Docker's `--read-only`: whoever tries hears EROFS. A [mount](Container::mount) can still be written.
    ///
    /// Without this, programs make, write and remove files there, also those that came with the image. Only this container sees that, and it goes with the
    /// container: the image never changes. What they write is in the machine's memory, and counts for the container.
    #[must_use]
    pub fn read_only(self) -> Container {
        Container {
            root: RootIs::ReadOnly,
            ..self
        }
    }
    /// An empty tree in memory lies at this path when the program starts, and covers what the image has there.
    ///
    /// If the folder isn't there, it's made, and belongs to root. In a [root that nobody can change](Container::read_only) it has to be in the image, or
    /// else the launch ends with [`StartError::BadMount`](carrick::StartError::BadMount). The tree's own root belongs to root too, and gets the rights
    /// that the folder has.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use carrick_linux::{Container, Image, Memory, Size};
    ///
    /// let build = Container::new(Image::pack("rootfs")?)
    ///     .mount("/tmp", Memory::with_limit(Size::mib(64)?))
    ///     .mount("/work", Memory::without_limit().may_run());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn mount(mut self, path: impl Into<Vec<u8>>, tree: Memory) -> Container {
        let path = path.into();
        self.mounts.push(Mount { path, tree });
        self
    }
    /// It may have so many threads and processes together, as with Docker's `--pids-limit`. Whoever wants one more hears EAGAIN. 0 is no limit.
    ///
    /// A child that has ended counts until somebody has waited for it: fork(2).
    #[must_use]
    pub fn most_threads(self, many: u32) -> Container {
        let most_threads = NonZeroU32::new(many).map(MostThreads::of);
        Container {
            most_threads,
            ..self
        }
    }
    /// Root runs it, whoever the image names. That gives the program more rights in its container than the image's author
    /// had in mind.
    ///
    /// Until carrick can run programs as other users, this is the only way to start such an image. It will mean the same
    /// after that.
    #[must_use]
    #[expect(
        clippy::wrong_self_convention,
        reason = "it's \"run it as root\", and no view of a container"
    )]
    pub fn as_root(self) -> Container {
        Container {
            user: Vec::new(),
            ..self
        }
    }
    /// What a machine needs to run it. Everything that only the image can tell comes out later, as a
    /// [`StartError`](carrick::StartError): whether the program is there, for example.
    pub fn launch(self) -> Result<LaunchSpec, BadContainer> {
        if !is_root(&self.user) && !wrong!(AnotherUserIsRoot) {
            return Err(BadContainer::User(self.user));
        }
        let folder = match &*self.folder {
            [] => b"/".into(),
            [b'/', ..] => self.folder,
            _ => return Err(BadContainer::Folder(self.folder)),
        };
        let mut args = self.entry_point;
        args.extend(self.args);
        let (args, env) = (all_text(args)?, all_text(environment(self.env))?);
        let path = args.first().ok_or(BadContainer::NoCommand)?;
        let placed = in_order(&self.mounts).map_err(|(mount, why)| BadContainer::Mount {
            path: mount.path.clone(),
            why,
        })?;
        let told: Vec<MountAt<'_>> = placed.iter().map(|one| one.told()).collect();
        let mut room = vec![0; MountList::len(&told).ok_or(BadContainer::TooLong)?];
        let first = First {
            path,
            folder: &text(folder)?,
            features: self.features,
            root: match wrong!(WhatItSaysOfItsRootStaysAtHome) {
                false => self.root,
                true => RootIs::default(),
            },
            mounts: MountList::write(&told, &mut room).ok_or(BadContainer::TooLong)?,
        };
        let args = match wrong!(OnlyItsNameGoesAlong) {
            false => &args,
            true => args.get(..1).unwrap_or_default(),
        };
        let payload = payload(&first, args, &env).ok_or(BadContainer::TooLong)?;
        Ok(LaunchSpec {
            image: (!wrong!(TheImageStaysAtHome)).then(|| self.image.shared()),
            most_threads: self.most_threads.filter(|_| !wrong!(TheLimitStaysAtHome)),
            ..LaunchSpec::new(LINUX, payload)
        })
    }
}

fn is_root(user: &[u8]) -> bool {
    let (user, group) = match user.iter().position(|&byte| byte == b':') {
        Some(at) => {
            let (user, group) = user.split_at(at);
            (user, group.get(1..).unwrap_or_default())
        }
        None => (user, &b""[..]),
    };
    [user, group]
        .into_iter()
        .all(|name| matches!(name, b"" | b"root" | b"0"))
}

/// What Docker gives every container whose image says nothing about it. `HOME` comes last there.
const PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const HOME: &str = "HOME=/root";

/// The variables that the program finds, each once. An image can bring as many as fit into its settings.
fn environment(mut said: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let host = [b"HOSTNAME=", HOST_NAME.to_bytes()].concat();
    let is_home = |one: &Vec<u8>| name(one) == name(HOME.as_bytes());
    // As in runc, an empty one is none. Only the last one counts.
    let last = said.iter().rfind(|one| is_home(one));
    let has_home = last.is_some_and(|one| one != b"HOME=" || wrong!(AnEmptyHomeStays));
    if !has_home {
        said.retain(|one| !is_home(one));
    }
    let home = (!has_home).then(|| HOME.into());
    let (mut all, mut places) = (Vec::new(), HashMap::new());
    for one in [PATH.into(), host].into_iter().chain(said).chain(home) {
        match places.entry(name(&one).to_vec()) {
            Entry::Vacant(place) => {
                place.insert(all.len());
                all.push(one);
            }
            Entry::Occupied(_) if wrong!(TheFirstVariableCounts) => {}
            Entry::Occupied(place) => {
                if let Some(there) = all.get_mut(*place.get()) {
                    *there = one;
                }
            }
        }
    }
    // Whatever has no `=` was there to take another one's place.
    all.retain(|one| one.contains(&b'='));
    all
}
fn name(variable: &[u8]) -> &[u8] {
    variable
        .split(|&byte| byte == b'=')
        .next()
        .unwrap_or_default()
}

fn text(bytes: Vec<u8>) -> Result<CString, BadContainer> {
    CString::new(bytes).map_err(|why| BadContainer::Zero(why.into_vec()))
}
fn all_text(all: Vec<Vec<u8>>) -> Result<Vec<CString>, BadContainer> {
    all.into_iter().map(text).collect()
}

/// Why nobody can start a [`Container`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BadContainer {
    /// Neither the image nor you have said what to run.
    NoCommand,
    /// This is an argument, a variable or the folder, and it has a zero in it. For Linux it would end there.
    Zero(Vec<u8>),
    /// The program would begin in this folder, and that is no absolute path.
    Folder(Vec<u8>),
    /// The image wants this user to run its program, and only root can yet. [`Container::as_root`] says that root is fine.
    User(Vec<u8>),
    /// There are 2³² arguments or more, or as many variables.
    TooLong,
    /// Nothing can be mounted there.
    Mount {
        /// As you gave it.
        path: Vec<u8>,
        /// What is wrong with it.
        why: BadMount,
    },
}
impl fmt::Display for BadContainer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BadContainer::NoCommand => f.write_str("the image has no command, and nobody gave one"),
            BadContainer::Zero(text) => {
                write!(
                    f,
                    "no program can get \"{}\", because of the zero in it",
                    text.escape_ascii()
                )
            }
            BadContainer::Folder(path) => {
                write!(
                    f,
                    "the folder to begin in is no absolute path: \"{}\"",
                    path.escape_ascii()
                )
            }
            BadContainer::User(user) => write!(
                f,
                "the image wants to run as the user \"{}\", and carrick can only run programs as root yet. \
                 `Container::as_root` says that root is fine",
                user.escape_ascii()
            ),
            BadContainer::TooLong => f.write_str("there are too many arguments or variables"),
            BadContainer::Mount { path, why } => write!(
                f,
                "nothing can be mounted at \"{}\": {why}",
                path.escape_ascii()
            ),
        }
    }
}
impl Error for BadContainer {}

/// `None` if there are 2³² arguments or more, or as many strings in the environment.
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
    use crate::{
        Packer,
        mounts::{BadSize, Size},
        without,
    };
    use carrick_linux_abi::{Feature, Programs, TreeLimit};
    use std::{num::NonZeroU64, sync::Arc};

    fn empty() -> Image {
        Image::of(Packer::new()).expect("an image with nothing in it")
    }
    fn with(settings: Settings) -> Container {
        Container::new(empty().with_settings(settings))
    }
    fn words(all: &[&str]) -> Vec<Vec<u8>> {
        all.iter().map(|&one| one.into()).collect()
    }
    /// The payload that says this.
    fn says(folder: &CStr, args: &[&CStr], env: &[&CStr], features: Features) -> Vec<u8> {
        let first = First {
            path: args[0],
            folder,
            features,
            root: RootIs::Writable,
            mounts: MountList::default(),
        };
        let mut wanted = vec![0; Payload::len(&first, args, env).expect("it's short")];
        Payload::write(&first, args, env, &mut wanted).expect("room");
        assert!(Payload::read(&wanted).is_some());
        wanted
    }
    const DOCKERS: [&CStr; 3] = [
        c"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        c"HOSTNAME=carrick",
        c"HOME=/root",
    ];

    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn a_container_takes_its_image_along() {
        let image = empty();
        let one = Container::new(image.clone()).command(["/bin/echo", "hello"]);
        let launch = one.launch().expect("a command");
        let file = launch.image.expect("the program's image goes along");
        // So a machine sees that two launches have the same one.
        assert!(Arc::ptr_eq(&file, &image.shared()));
        assert_eq!(launch.personality, LINUX);
    }
    /// Whoever asks for none has no limit, and 0 is none either, as with Docker.
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn a_launch_takes_its_limit_along() {
        let one = Container::new(empty()).command(["/it"]);
        let most = |one: Container| {
            let launch = one.launch().expect("a command");
            launch.most_threads.map(MostThreads::count)
        };
        assert_eq!(most(one.clone()), None);
        assert_eq!(most(one.clone().most_threads(0)), None);
        assert_eq!(most(one.most_threads(7)), Some(7), "the limit goes along");
    }
    /// As with Docker, its programs can change their root, unless whoever starts it says that nobody can.
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn a_launch_says_whether_its_root_stays() {
        let one = Container::new(empty()).command(["/it"]);
        for (one, is) in [
            (one.clone(), RootIs::Writable),
            (one.read_only(), RootIs::ReadOnly),
        ] {
            let launch = one.launch().expect("a command");
            let payload = Payload::read(&launch.payload).expect("a payload");
            assert_eq!(payload.first().root, is, "what may happen to its root");
        }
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
            let launch = one.launch().expect("a command");
            let payload = Payload::read(&launch.payload).expect("a payload");
            assert_eq!(payload.first().features, features, "without {off:?}");
        }
    }
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn a_container_says_what_to_run() {
        let off = Features::without([Feature::Sockets, Feature::Internet]).expect("a whole set");
        let one = Container {
            env: words(&["A=1", "HOME=/home/me", "B=2"]),
            folder: "/home/me".into(),
            features: off,
            ..Container::new(empty()).command(["echo", "hello", "you"])
        };
        let env = [DOCKERS[0], DOCKERS[1], c"A=1", c"HOME=/home/me", c"B=2"];
        let wanted = says(c"/home/me", &[c"echo", c"hello", c"you"], &env, off);
        let launch = one.launch().expect("a command");
        assert_eq!(launch.payload, wanted, "what the kernel gets to run");
    }
    /// The same for every container, whether its image says something or not.
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn a_container_begins_as_docker_does() {
        let launch = Container::new(empty()).command(["sh"]).launch();
        let wanted = says(c"/", &[c"sh"], &DOCKERS, Features::default());
        assert_eq!(launch.expect("a command").payload, wanted);
    }
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn an_image_says_how_it_is_started() {
        let settings = Settings {
            entry_point: words(&["/init", "--"]),
            args: words(&["serve"]),
            env: words(&["PATH=/opt/bin", "PORT=80"]),
            folder: "/srv".into(),
            user: "0:0".into(),
        };
        let env = [c"PATH=/opt/bin", DOCKERS[1], c"PORT=80", DOCKERS[2]];
        let run = |one: Container| one.launch().expect("a command").payload;
        let wanted = |args: &[&CStr]| says(c"/srv", args, &env, Features::default());
        let own = run(with(settings.clone()));
        assert_eq!(own, wanted(&[c"/init", c"--", c"serve"]));
        // As with `docker run`, the entry point stays.
        let other = run(with(settings.clone()).command(["help", "me"]));
        assert_eq!(
            other,
            wanted(&[c"/init", c"--", c"help", c"me"]),
            "what was behind the entry point"
        );
        let without = Container {
            entry_point: Vec::new(),
            ..with(settings)
        };
        assert_eq!(run(without), wanted(&[c"serve"]));
    }
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn whoever_starts_it_has_the_last_word() {
        let env = |image: &[&str], mine: &[&str]| {
            let mut one = with(Settings {
                env: words(image),
                ..Settings::default()
            });
            one.env.extend(words(mine));
            let all = environment(one.env).into_iter();
            all.map(|one| String::from_utf8(one).expect("text"))
                .collect::<Vec<_>>()
        };
        let [path, host, home] = DOCKERS.map(|one| one.to_str().expect("text"));
        assert_eq!(env(&["A=1"], &[]), [path, host, "A=1", home]);
        let mine = env(
            &["A=1", "HOME=/image"],
            &["HOME=/mine", "HOSTNAME=mine", "A=2", "A="],
        );
        assert_eq!(
            mine,
            [path, "HOSTNAME=mine", "A=", "HOME=/mine"],
            "the last one counts"
        );
        // Without a `=` it goes.
        assert_eq!(env(&["A=1"], &["PATH", "HOME", "A", "B"]), [host]);
        assert_eq!(env(&["PATH"], &["PATH=/mine"]), ["PATH=/mine", host, home]);
        // An empty HOME says nothing, and only the last one counts.
        for (image, mine) in [
            (&["HOME=", "A=1"][..], &[][..]),
            (&["HOME=/image", "A=1"], &["HOME="]),
        ] {
            let all = env(image, mine);
            assert_eq!(all, [path, host, "A=1", home], "an empty HOME is none");
        }
        assert_eq!(env(&["HOME="], &["HOME=/mine"]), [path, host, "HOME=/mine"]);
    }
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn another_user_is_refused_until_somebody_says_root() {
        let of = |user: &str| {
            let user = user.into();
            with(Settings {
                user,
                ..Settings::default()
            })
            .command(["sh"])
        };
        for root in ["", "root", "0", "0:0", "root:root", "root:0", ":0"] {
            of(root).launch().expect(root);
        }
        for other in ["nobody", "1", "0:5", "root:adm", "00", "root:root:root"] {
            let refused = of(other).launch().map(drop);
            let wanted = Err(BadContainer::User(other.into()));
            assert_eq!(refused, wanted, "it runs as root, and nobody said so");
            let as_root = of(other).as_root().launch().expect("root is fine");
            assert_eq!(as_root.payload, of("").launch().expect("root").payload);
        }
        let why = BadContainer::User("nobody".into()).to_string();
        assert!(
            why.contains("\"nobody\"") && why.contains("as_root"),
            "{why}"
        );
    }
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn what_no_program_can_get_is_named() {
        let refused = |one: Container| one.launch().map(drop).expect_err("it was launched");
        let sh = || Container::new(empty()).command(["sh"]);
        assert_eq!(refused(Container::new(empty())), BadContainer::NoCommand);
        let zero = BadContainer::Zero(b"a\0b".into());
        assert_eq!(refused(sh().command([&b"sh"[..], b"a\0b"])), zero);
        let (mut env, mut folder) = (sh(), sh());
        env.env.push(b"A=\0".into());
        assert_eq!(refused(env), BadContainer::Zero(b"A=\0".into()));
        folder.folder = b"/\0".into();
        assert_eq!(refused(folder.clone()), BadContainer::Zero(b"/\0".into()));
        folder.folder = "srv".into();
        assert_eq!(refused(folder), BadContainer::Folder("srv".into()));
        assert_eq!(
            zero.to_string(),
            r#"no program can get "a\x00b", because of the zero in it"#
        );
    }
    /// In which order the kernel gets them, and with what.
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn mounts_go_along_and_the_outer_one_first() {
        let small = Memory::with_limit(Size::mib(1).expect("more than 0"));
        let one = Container::new(empty())
            .command(["sh"])
            .mount("/a//b/./c/", small)
            .mount("/a", Memory::without_limit().may_run())
            .mount("/z/y", small);
        let launch = one.launch().expect("a command");
        let payload = Payload::read(&launch.payload).expect("a payload");
        let all: Vec<_> = payload.first().mounts.iter().collect();
        let limit = NonZeroU64::new(1 << 20).map(TreeLimit);
        let of = |path, limit, programs| MountAt {
            path,
            limit,
            programs,
        };
        assert_eq!(
            all,
            [
                of(c"/a", None, Programs::MayRun),
                of(c"/z/y", limit, Programs::NeverRun),
                of(c"/a/b/c", limit, Programs::NeverRun),
            ],
            "the outer one comes first"
        );
    }
    #[test]
    #[cfg_attr(miri, ignore = "it needs a file")]
    fn a_place_that_no_mount_can_have_is_named() {
        let any = Memory::without_limit();
        let refused = |paths: &[&str]| {
            let all = paths
                .iter()
                .fold(Container::new(empty()).command(["sh"]), |one, path| {
                    one.mount(*path, any)
                });
            match all.launch().map(drop) {
                Err(BadContainer::Mount { path, why }) => {
                    assert_eq!(&path, paths[paths.len() - 1].as_bytes());
                    why
                }
                other => panic!("nobody says what is wrong with {paths:?}: {other:?}"),
            }
        };
        assert_eq!(refused(&["work"]), BadMount::NotAbsolute);
        assert_eq!(refused(&[""]), BadMount::NotAbsolute);
        assert_eq!(refused(&["/a/../b"]), BadMount::HasDots);
        assert_eq!(refused(&["/a\0b"]), BadMount::HasZero);
        for reserved in ["/", "//.", "/proc", "/proc/1", "/dev", "/dev/"] {
            assert_eq!(refused(&[reserved]), BadMount::Reserved, "{reserved}");
        }
        assert_eq!(refused(&["/a", "/b", "//a/."]), BadMount::Twice);
        let name = "x".repeat(4095);
        assert_eq!(refused(&[&format!("/{name}")]), BadMount::TooLong);
        let many: Vec<String> = (0..61).map(|n| format!("/{n}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(refused(&many), BadMount::TooMany);

        let fine = ["/dev/shm", "/devices", "/process", &name[..4094]];
        let fine = fine.map(|path| {
            if path.starts_with('/') {
                path.to_owned()
            } else {
                format!("/{path}")
            }
        });
        let all = (fine.iter()).fold(Container::new(empty()).command(["sh"]), |one, path| {
            one.mount(path.as_str(), any)
        });
        all.launch().expect("none of them is anybody's");
        let why = BadContainer::Mount {
            path: b"/\xff".into(),
            why: BadMount::Reserved,
        };
        assert_eq!(
            why.to_string(),
            r#"nothing can be mounted at "/\xff": that place belongs to the container itself"#
        );
    }
    #[test]
    fn a_limit_is_never_nothing() {
        assert_eq!((Size::bytes(0), Size::mib(0)), (Err(BadSize), Err(BadSize)));
        assert_eq!(Size::mib(1 << 44), Err(BadSize), "it would be 0 again");
        assert_eq!(Size::mib(1), Size::bytes(1 << 20));
    }
}

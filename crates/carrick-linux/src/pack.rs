//! What Linux says of the files in an image, and the files that carrick has in each. [`carrick_pack`] writes the packed file.
use carrick_linux_abi::{Device, FileKind, Gid, HOST_NAME, Mode, Owner, Uid};
use carrick_pack::{Contents, PackError, Tree, TreePath};
use carrick_wire::{
    WallTime,
    image::{self, OwnerBytes},
    wrong,
};
use std::fs::File;

/// What `stat` shows of a file beside its size and its names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct About {
    /// Whose it is.
    pub user: Uid,
    /// Which group's it is.
    pub group: Gid,
    /// Who may do what: the lowest twelve bits. The [`Packer`] knows itself what kind of file it is, and ignores the others.
    pub mode: Mode,
    /// When it was last changed.
    pub modified: WallTime,
}
impl About {
    /// Root's, and from the beginning of 1970.
    fn roots(mode: u32) -> About {
        About {
            user: Uid(0),
            group: Gid(0),
            mode: Mode(mode),
            modified: WallTime(0),
        }
    }
    /// The same in the packed file's words, for a file of this kind.
    fn of_a(self, kind: FileKind, is: Device) -> carrick_pack::About {
        let owner = Owner::new(is, self.user, self.group, self.mode.of_a(kind));
        carrick_pack::About {
            owner: OwnerBytes::of(&owner),
            runnable: self.mode.lets_somebody_run(),
            modified: self.modified,
        }
    }
}

/// What is neither a file nor a folder nor a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Special {
    /// A device that gives one character after another, such as a terminal.
    Characters(Device),
    /// A device that gives blocks, such as a disk.
    Blocks(Device),
    /// A named pipe, as mkfifo(3) makes one.
    Pipe,
}

/// Builds a tree of files with what Linux says of them, and writes it into one packed file.
///
/// The folder that something goes into has to be there already. A name can't be given twice, but whoever adds a folder
/// again changes what is said [about](About) it, and that's how the root gets its own.
///
/// ```
/// use carrick_linux::{About, Contents, Gid, Image, Mode, Packer, TreePath, Uid, WallTime};
///
/// let mut files = Packer::new();
/// let about = About { user: Uid(0), group: Gid(0), mode: Mode(0o755), modified: WallTime(0) };
/// files.folder(&TreePath::new("/bin")?, about)?;
/// files.file(&TreePath::new("/bin/hello")?, about, Contents::Here(b"#!/bin/sh\necho hello\n".into()))?;
/// files.link(&TreePath::new("/bin/hi")?, about, b"hello")?;
/// let image = Image::of(files)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// **Carrick puts files of its own over each image,** where Docker mounts something: `/dev/null`, `/etc/hostname`,
/// `/etc/hosts` and an empty `/etc/resolv.conf`. They take the place of whatever has the name. And `/dev`, `/etc`, `/proc`,
/// `/sys` and `/tmp` are there, empty if nobody brought them.
#[derive(Debug)]
pub struct Packer<'a>(Tree<'a>);
impl Default for Packer<'_> {
    fn default() -> Self {
        Packer::new()
    }
}
impl<'a> Packer<'a> {
    /// Only the root is there.
    pub fn new() -> Packer<'a> {
        Packer(Tree::new(
            About::roots(0o755).of_a(FileKind::Folder, Device::NONE),
        ))
    }
    /// If the folder is there already, only what is said about it changes.
    pub fn folder(&mut self, at: &TreePath, about: About) -> Result<(), PackError> {
        (self.0).folder(at, about.of_a(FileKind::Folder, Device::NONE))
    }
    /// A file. Its bytes are asked for later, in the order in which the files were added.
    pub fn file(
        &mut self,
        at: &TreePath,
        about: About,
        bytes: Contents<'a>,
    ) -> Result<(), PackError> {
        (self.0).file(at, about.of_a(FileKind::File, Device::NONE), bytes)
    }
    /// A symbolic link. Where it leads has 1 to 4,095 bytes, none of them zero. There needn't be anything.
    pub fn link(&mut self, at: &TreePath, about: About, target: &[u8]) -> Result<(), PackError> {
        (self.0).link(at, about.of_a(FileKind::Link, Device::NONE), target)
    }
    /// One more name for something that is there and isn't a folder, as `ln` makes one.
    pub fn same_file(&mut self, at: &TreePath, as_: &TreePath) -> Result<(), PackError> {
        self.0.same_file(at, as_)
    }
    /// A device, or a named pipe.
    pub fn device(&mut self, at: &TreePath, about: About, which: Special) -> Result<(), PackError> {
        let (kind, is) = match which {
            Special::Characters(device) => (FileKind::Characters, device),
            Special::Blocks(device) => (FileKind::Blocks, device),
            Special::Pipe if wrong!(APipeIsADevice) => (FileKind::Characters, Device::NONE),
            Special::Pipe => (FileKind::Pipe, Device::NONE),
        };
        self.0.special(at, about.of_a(kind, is))
    }

    /// Writes the tree into the file, and nothing of what was in there stays.
    ///
    /// The same tree gives the same bytes on every host, if its files were added in the same order. In another order each
    /// file's bytes lie elsewhere, because they are written as they come, and all else is the same.
    pub fn write(self, into: &mut File) -> Result<(), PackError> {
        self.write_up_to(image::MOST, into)
    }
    /// The same, but the file may only have so many bytes. No machine takes more than 16 GiB, whatever `most` says. If it
    /// gets larger, that's [`PackError::TooLarge`]. So whoever packs an image of a stranger keeps some room on the disk.
    pub fn write_up_to(mut self, most: u64, into: &mut File) -> Result<(), PackError> {
        self.add_ours()?;
        self.0.write_up_to(most, into)
    }

    /// What Docker mounts into each container. There are no mounts yet, and all containers have one name. So each image has
    /// these files.
    fn add_ours(&mut self) -> Result<(), PackError> {
        for (path, mode) in [
            ("/dev", 0o755),
            ("/etc", 0o755),
            ("/proc", 0o755),
            ("/sys", 0o755),
            ("/tmp", 0o1777),
        ] {
            let path = TreePath::new(path)?;
            if !self.0.has(&path) {
                self.folder(&path, About::roots(mode))?;
            }
        }
        let null = TreePath::new("/dev/null")?;
        self.forget(&null)?;
        self.device(
            &null,
            About::roots(0o666),
            Special::Characters(Device::NULL),
        )?;

        let name = HOST_NAME.to_string_lossy();
        let more = match wrong!(OtherBytesHaveTheSameVersion) {
            false => "",
            true => "127.0.0.1\tmore\n",
        };
        // The first two lines are Debian's for a machine without an address of its own.
        let hosts = format!(
            "127.0.0.1\tlocalhost\n\
             127.0.1.1\t{name}\n\
             ::1\tlocalhost ip6-localhost ip6-loopback\n\
             fe00::\tip6-localnet\n\
             ff00::\tip6-mcastprefix\n\
             ff02::1\tip6-allnodes\n\
             ff02::2\tip6-allrouters\n\
             {more}"
        );
        for (path, text) in [
            ("/etc/hostname", format!("{name}\n")),
            ("/etc/hosts", hosts),
            ("/etc/resolv.conf", String::new()),
        ] {
            let path = TreePath::new(path)?;
            self.forget(&path)?;
            self.file(&path, About::roots(0o644), Contents::Here(text.into()))?;
        }
        Ok(())
    }
    /// If there is something with this name, it goes.
    fn forget(&mut self, at: &TreePath) -> Result<(), PackError> {
        match wrong!(TheImagesOwnFilesStay) {
            false => self.0.remove(at),
            true => Ok(()),
        }
    }
}

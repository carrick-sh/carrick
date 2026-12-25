//! The images of [`early`](crate::early)'s cases, packed for carrick. [`Linux::early`](crate::native::Linux::early) gives Docker the same.
//!
//! Each becomes one archive first, whoever has made it, and [`unpacked`] is the only one who reads it. **An official image goes that way
//! until carrick can put layers together by itself.**

use crate::{
    early::{self, Early},
    programs::{Case, TargetArch, named},
    yardstick::{self, Entry},
};
use carrick::LaunchSpec;
use carrick_linux::{
    About, Container, Contents, Gid, Image, Mode, Packer, TreePath, Uid, WallTime,
};
use std::{
    ffi::CString,
    fs,
    io::{self, Read},
    iter,
};
use tar::{Archive, EntryType};

/// What the cases of one entry find on carrick.
pub struct ForCarrick {
    image: Image,
    /// The folder that our programs are in, with a slash at its end.
    ours: &'static str,
}
impl ForCarrick {
    pub fn new(early: &Early, arch: TargetArch) -> io::Result<ForCarrick> {
        let mut entries = Vec::new();
        let (mut packer, ours) = match early.image {
            early::Image::Small => {
                entries.extend(early::FOLDERS.iter().map(|path| yardstick::folder(*path)));
                let texts = early::TEXTS.iter();
                entries.extend(texts.map(|(path, text)| yardstick::runs(*path, *text)));
                for (path, program) in early::PROGRAMS {
                    let path = path.as_bytes().to_vec();
                    let program = yardstick::program(named(program), arch)?;
                    entries.push(Entry { path, ..program })
                }
                (Packer::new(), "/")
            }
            early::Image::Yardstick => {
                entries.extend(yardstick::entries(arch)?);
                (Packer::new(), "/")
            }
            early::Image::Official(which) => {
                let mut packer = Packer::new();
                unpacked(&mut packer, fs::File::open(which.archive(arch)?)?)?;
                entries.push(yardstick::folder("carrick"));
                (packer, "/carrick/")
            }
        };
        let mut programs: Vec<_> = early.programs.iter().collect();
        programs.extend(early.cases(arch).filter_map(Case::ours));
        programs.sort_unstable_by_key(|spec| spec.name);
        programs.dedup_by_key(|spec| spec.name);
        for spec in programs.into_iter().filter(|spec| spec.is_for(arch)) {
            let program = yardstick::program(spec, arch)?;
            let path = [ours.trim_start_matches('/').as_bytes(), &program.path].concat();
            entries.push(Entry { path, ..program })
        }
        unpacked(&mut packer, &yardstick::archive(&entries)?[..])?;
        let image = Image::of(packer).map_err(io::Error::other)?;
        Ok(ForCarrick { image, ours })
    }
    /// The case as process 1 of a container, as Docker starts it.
    pub fn launch(&self, case: &Case) -> LaunchSpec {
        let program = match case.is_ours {
            true => format!("{}{}", self.ours, case.program),
            false => format!("/{}", case.program),
        };
        let args = iter::once(program).chain(case.args.iter().map(|arg| arg.to_string()));
        let env = case.env.iter().map(|one| CString::new(*one));
        crate::run::with_output(LaunchSpec::from(Container {
            env: env.collect::<Result<_, _>>().expect("no zeros"),
            ..Container::new(self.image.clone()).command(args)
        }))
    }
}

/// All of this archive goes into the tree.
fn unpacked(packer: &mut Packer<'_>, archive: impl Read) -> io::Result<()> {
    let at = |path: &[u8]| {
        let path = path.strip_prefix(b"./").unwrap_or(path);
        let path = path.strip_suffix(b"/").unwrap_or(path);
        TreePath::new([b"/", path].concat()).map_err(io::Error::other)
    };
    // A file may come behind its other names.
    let mut names = Vec::new();
    for entry in Archive::new(archive).entries()? {
        let mut entry = entry?;
        let head = entry.header();
        let number = |number: u64| u32::try_from(number).map_err(io::Error::other);
        let about = About {
            user: Uid(number(head.uid()?)?),
            group: Gid(number(head.gid()?)?),
            mode: Mode(head.mode()? & 0o7777),
            modified: WallTime(
                i64::try_from(head.mtime()?).map_err(io::Error::other)? * 1_000_000_000,
            ),
        };
        let (kind, path) = (head.entry_type(), at(&entry.path_bytes())?);
        let leads_to = entry.link_name_bytes().unwrap_or_default().into_owned();
        let packed = match kind {
            EntryType::Directory => packer.folder(&path, about),
            EntryType::Symlink => packer.link(&path, about, &leads_to),
            EntryType::Link => {
                names.push((path, at(&leads_to)?));
                Ok(())
            }
            EntryType::Regular => {
                let mut bytes = Vec::new();
                entry.read_to_end(&mut bytes)?;
                packer.file(&path, about, Contents::Here(bytes))
            }
            other => return Err(io::Error::other(format!("{path:?} is a {other:?}"))),
        };
        packed.map_err(io::Error::other)?
    }
    let mut names = names.iter();
    let named = names.try_for_each(|(path, first)| packer.same_file(path, first));
    named.map_err(io::Error::other)
}

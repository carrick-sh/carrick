//! Which packed images the machine has.
use crate::{Error, link::Link, lock};
use carrick_machine::{Gpa, ImageFile};
use carrick_wire::wrong;
use std::{collections::BTreeMap, fs::File, os::unix::fs::MetadataExt, sync::Mutex};

/// Where an image is in the guest's memory. It's there: only [`Images::place`] makes one, once the machine has the image. So
/// no launch can name a place where nothing is yet.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Place {
    pub at: Gpa,
    pub len: u64,
}
/// Each file that is mapped, by what the host knows it by: its device, and its number there. As long as it's mapped, no
/// other file gets that number, even if this one has no name any more.
#[derive(Default)]
pub(crate) struct Images(Mutex<BTreeMap<(u64, u64), Place>>);
impl Images {
    /// Maps the file, unless it is there already. If it is, it still has to have the same length, or somebody has changed it.
    /// `None` once every CPU has left.
    pub fn place(&self, file: &File, link: &Link) -> Option<Result<Place, Error>> {
        let (known, len) = match file.metadata() {
            Ok(it) => ((it.dev(), it.ino()), it.len()),
            Err(why) => return Some(Err(Error::Host(why))),
        };
        // Whoever starts another program of this image meanwhile waits here, and finds it.
        let mut all = lock(&self.0);
        if let Some(there) = all.get(&known)
            && !wrong!(AnImageIsMappedTwice)
        {
            let same = there.len == len || wrong!(ALongerFileIsTheSame);
            return Some(if same {
                Ok(*there)
            } else {
                Err(Error::BadImage)
            });
        }
        let image = match ImageFile::open(file) {
            Ok(image) => image,
            Err(why) => return Some(Err(why.into())),
        };
        let (_, len) = image.mapping();
        if wrong!(TheCommandGoesFirst) {
            let at = link.image_area()?.start;
            return Some(Ok(Place { at, len }));
        }
        Some(match link.map_image(image)? {
            Ok(at) => {
                let new = Place { at, len };
                all.insert(known, new);
                Ok(new)
            }
            Err(why) => Err(why.into()),
        })
    }
}

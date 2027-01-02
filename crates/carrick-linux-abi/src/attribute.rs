//! Extended attributes: xattr(7), setxattr(2), and capabilities(7) for the one that a program can have.
use crate::{FromArg, call::only_here::OnlyHere};
use carrick_wire::{Cursor, low_half, record, wrong};

/// What setxattr(2) does if the attribute is there, and if it isn't. With both flags it's an error either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PutAttribute {
    /// `XATTR_CREATE`: if it's there, that is EEXIST.
    pub only_a_new_one: bool,
    /// `XATTR_REPLACE`: if it isn't, that is ENODATA.
    pub only_one_that_is_there: bool,
}
impl OnlyHere for PutAttribute {}
impl FromArg for PutAttribute {
    fn from_arg(raw: u64) -> Option<PutAttribute> {
        const CREATE: u32 = 1;
        const REPLACE: u32 = 2;
        let flags = low_half(raw);
        (flags & !(CREATE | REPLACE) == 0 || wrong!(AnyFlagPutsAnAttribute)).then_some(
            PutAttribute {
                only_a_new_one: flags & CREATE != 0,
                only_one_that_is_there: flags & REPLACE != 0,
            },
        )
    }
}

/// Whose attribute it is. Its name says so, up to the first dot: xattr(7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttributeSpace {
    /// `user.`, and whether there is anything behind the dot.
    User(Called),
    /// `trusted.`, for a program that may do all that root may: it has `CAP_SYS_ADMIN`.
    Trusted,
    /// `security.`, which is for the same programs.
    Security(Called),
    /// `security.capability`: what a program may do once it runs.
    Capability,
    /// `system.posix_acl_access` and `system.posix_acl_default`: acl(5).
    Acl,
    /// A space that nobody knows, or a name without a dot.
    Unknown,
}
/// Whether an attribute has a name within its space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Called {
    Something,
    Nothing,
}
impl AttributeSpace {
    /// Bare: a name as a program wrote it, without its zero.
    pub fn of(name: &[u8]) -> AttributeSpace {
        let called = |rest: &[u8]| {
            if rest.is_empty() && !wrong!(AnAttributeNeedsNoName) {
                Called::Nothing
            } else {
                Called::Something
            }
        };
        match name {
            b"security.capability" => return AttributeSpace::Capability,
            b"system.posix_acl_access" | b"system.posix_acl_default" => return AttributeSpace::Acl,
            _ => {}
        }
        if let Some(rest) = name.strip_prefix(b"user.") {
            AttributeSpace::User(called(rest))
        } else if let Some(rest) = name.strip_prefix(b"security.") {
            AttributeSpace::Security(called(rest))
        } else if name.starts_with(b"trusted.") {
            AttributeSpace::Trusted
        } else {
            AttributeSpace::Unknown
        }
    }
}

record! {
    /// `struct vfs_cap_data` of linux/capability.h, as capabilities(7) describes it: the second version, which has sets of 64 bits. In the third one
    /// a user's number follows, the one that is root in the namespace for which the file has them.
    ///
    /// Bare: `version` has a flag in its lowest bits, and `sets` has a bit for each capability.
    pub struct FileCapabilities { version: u32, sets: [u32; 4] }
}
impl FileCapabilities {
    const SECOND: u32 = 0x0200_0000;
    const THIRD: u32 = 0x0300_0000;
    /// The only flag: the program has them at once, and needn't ask.
    const AT_ONCE: u32 = 1;
    /// What a program may put at a file, and what of it stays. Of the third version for the first namespace's own root that is the second version, and
    /// whoever reads it gets that *(record: `file_attributes-capability`)*. `None` if it's nothing of the kind. Linux takes an empty one, too.
    ///
    /// Bare: a record with one of two lengths, as a program wrote it.
    pub fn kept(value: &[u8]) -> Option<KeptCapabilities> {
        if value.is_empty() {
            return Some(KeptCapabilities::AsTheyAre);
        }
        let mut from = Cursor::new(value);
        let its: FileCapabilities = from.take()?;
        let root: Option<u32> = from.take();
        if !from.is_empty() {
            return None;
        }
        match (its.version & !Self::AT_ONCE, root) {
            (Self::SECOND, None) => Some(KeptCapabilities::AsTheyAre),
            (Self::THIRD, Some(0)) => {
                Some(KeptCapabilities::AsTheSecondVersion(FileCapabilities {
                    version: Self::SECOND | its.version & Self::AT_ONCE,
                    ..its
                }))
            }
            (Self::THIRD, Some(_)) => Some(KeptCapabilities::AsTheyAre),
            _ => None,
        }
    }
}
/// What of a file's capabilities stays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeptCapabilities {
    AsTheyAre,
    AsTheSecondVersion(FileCapabilities),
}

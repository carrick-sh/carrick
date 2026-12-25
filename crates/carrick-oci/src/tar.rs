//! What a tar says about its files, read with suspicion: POSIX's own format with its extended heads, and GNU's with its
//! long names. It knows nothing of what is in a file, nor of any other file.
//!
//! What it doesn't know it refuses, because a file that is left out or has the wrong name would do harm later. Where
//! readers differ, it does what Docker does, and `tests/oci/docker` has the record.
use crate::{
    Attributes, Error,
    tree::{ANYBODYS, Budget},
    unpack::{Allowed, Unpacked},
};
use carrick_linux::{Device, Gid, Mode, Uid, WallTime};
use carrick_wire::{Cursor, bytes_of, low_half, wrong};
use std::collections::BTreeMap;

const BLOCK: u64 = 512;
/// The most bytes of an extended head, or of a long name. Such a thing is in memory.
const LONGEST_HEAD: u64 = 1 << 20;
/// Linux takes no longer path, with its zero.
pub(crate) const LONGEST_PATH: usize = 4096;
/// The longest name of an extended attribute, and the largest value, on Linux.
const EXTENDED: (usize, usize) = (255, 65536);

carrick_wire::record! {
    /// The block before each file. `ustar` in the magic says that all of it means something.
    struct Raw {
        name: [u8; 100], mode: [u8; 8], user: [u8; 8], group: [u8; 8], size: [u8; 12], modified: [u8; 12],
        checksum: [u8; 8], kind: u8, link: [u8; 100], magic: [u8; 6], version: [u8; 2], _user_name: [u8; 32],
        _group_name: [u8; 32], major: [u8; 8], minor: [u8; 8], prefix: Prefix, _rest: [u8; 8], end: [u8; 4],
    }
    /// The first part of a name that is too long for its own field. GNU's tar has two times at its beginning instead, and
    /// the archives of `star` have them at its end.
    struct Prefix { accessed: [u8; 12], changed: [u8; 12], middle: [u8; 107], end: [u8; 24] }
}
impl Raw {
    /// Whatever its version is. Nobody looks at that, and Docker doesn't either.
    fn is_posix(&self) -> bool {
        let old = wrong!(OnlyOneVersionHasAPrefix) && self.version != *b"00";
        self.magic == *b"ustar\0" && !old
    }
    fn is_gnu(&self) -> bool {
        self.magic == *b"ustar " && self.version == *b" \0"
    }
    fn prefix(&self) -> &[u8] {
        let all = bytes_of(&self.prefix);
        if self.is_posix() {
            let is_star = self.end == *b"tar\0" && !wrong!(ATimeIsPartOfAName);
            let most = all.strip_suffix(&self.prefix.end).filter(|_| is_star);
            return until_zero(most.unwrap_or(all));
        }
        // Before version 1.8, Go's writer had a mistake: a few of its archives say that they are GNU's, and still have a name
        // in two parts. Docker is written in Go. So whatever can't be two times is a part of the name, as for Go's own reader.
        let times = [&self.prefix.accessed, &self.prefix.changed];
        let has_times = times.into_iter().all(is_time) && !wrong!(ATimeIsPartOfAnOldName);
        if !self.is_gnu() || has_times || wrong!(AnOldNameHasOnePart) {
            return &[];
        }
        let part = until_zero(all);
        if part.is_ascii() || wrong!(AnyBytesArePartOfAnOldName) {
            part
        } else {
            &[]
        }
    }
}
/// Could this be a time in a head of GNU's? If it begins with a zero, there is none, and that's fine too.
fn is_time(field: &[u8; 12]) -> bool {
    match field {
        [0, ..] => true,
        [0x80..=0xff, ..] => number_or_less(field).is_ok(),
        _ => {
            let is_space = |byte: &u8| matches!(byte, 0 | b' ');
            let first = field.iter().position(|byte| !is_space(byte));
            let last = field.iter().rposition(|byte| !is_space(byte));
            let digits = first.zip(last).and_then(|(a, b)| field.get(a..=b));
            let digits = until_zero(digits.unwrap_or_default());
            digits.iter().all(|byte| matches!(byte, b'0'..=b'7'))
        }
    }
}

/// One file as an archive has it.
#[derive(Debug)]
pub(crate) struct Head {
    /// As it stands there. Nobody has looked where it leads.
    pub(crate) name: Vec<u8>,
    pub(crate) attributes: Attributes,
    pub(crate) what: What,
}

#[derive(Debug)]
pub(crate) enum What {
    Folder,
    /// How many bytes, and how far into the tar they begin.
    File {
        size: u64,
        at: u64,
    },
    /// A symbolic link, and what it says.
    Link(Box<[u8]>),
    /// Another name for a file that has this one.
    Same(Vec<u8>),
    Characters(Device),
    Blocks(Device),
    Pipe,
}

/// A layer's tar, one head after the other.
pub(crate) struct Archive<'a> {
    from: Unpacked<'a>,
    /// So much is left of the last file, with what fills its last block.
    rest: u64,
    over: bool,
}

/// What stands before a head because it has no room for it.
#[derive(Default)]
struct More {
    posix: BTreeMap<Vec<u8>, Vec<u8>>,
    /// GNU's. If it's empty, the head itself has the name.
    name: Vec<u8>,
    link: Vec<u8>,
}

impl More {
    fn name(&self) -> Option<&[u8]> {
        let long = (!self.name.is_empty()).then_some(&*self.name);
        long.or(self.get(b"path"))
    }
    fn link(&self) -> Option<&[u8]> {
        let long = (!self.link.is_empty()).then_some(&*self.link);
        long.or(self.get(b"linkpath"))
    }
    /// An empty value means that the head itself has it.
    fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.posix
            .get(key)
            .map(|it| &**it)
            .filter(|it| !it.is_empty())
    }
}

type Why = &'static str;

impl<'a> Archive<'a> {
    pub(crate) fn new(from: Unpacked<'a>) -> Archive<'a> {
        Archive {
            from,
            rest: 0,
            over: false,
        }
    }

    pub(crate) fn bad(&self, name: &[u8], why: impl Into<String>) -> Error {
        self.from.bad(Some(name), why)
    }

    /// May it go on? For work that needs no new piece.
    pub(crate) fn ask(&mut self) -> Result<(), Error> {
        self.from.ask()
    }

    /// The next file. It goes past what is in the last one. Each extended head counts as a name, because reading one takes
    /// memory and time, and nobody says that a file comes behind it.
    pub(crate) fn next(&mut self, names: &mut Budget) -> Result<Option<Head>, Error> {
        let rest = std::mem::take(&mut self.rest);
        if self.from.skip(rest)? < rest {
            return Err(self.from.bad(None, "the tar ends in the middle of a file"));
        }
        let mut more = More::default();
        while let Some(raw) = self.raw()? {
            match raw.kind {
                b'x' => {
                    // The last one counts. What came before it goes first, or both would be in memory.
                    if !wrong!(TheOldHeadStays) {
                        more.posix.clear();
                    }
                    let text = self.text(&raw, names)?;
                    more.posix = posix(&text).map_err(|why| self.from.bad(None, why))?;
                }
                // They are for all files that come. Docker leaves them out, and an archive made by git has one.
                b'g' if wrong!(HeadsForAllAreFree) => {
                    drop(self.text(&raw, &mut Budget::new(u64::MAX))?)
                }
                b'g' => drop(self.text(&raw, names)?),
                b'L' => {
                    more.name.clear();
                    more.name = until_zero(&self.text(&raw, names)?).to_vec();
                    if more.name.is_empty() && wrong!(NoNameIsTheRoot) {
                        more.name = b"/".to_vec();
                    }
                }
                b'K' => {
                    more.link.clear();
                    more.link = until_zero(&self.text(&raw, names)?).to_vec();
                }
                _ => {
                    let name = name(&raw, &more);
                    let head = self.head(&raw, &more, name.clone());
                    return head.map(Some).map_err(|why| self.bad(&name, why));
                }
            }
        }
        Ok(None)
    }

    /// Reads the tar to its end, and compares its digest.
    pub(crate) fn finish(self) -> Result<Allowed<'a>, Error> {
        self.from.finish()
    }

    /// The next block, which has to be a head. Two blocks of zeros are the end, and so is the end of the file.
    fn raw(&mut self) -> Result<Option<Raw>, Error> {
        if self.over {
            return Ok(None);
        }
        let mut zeros = false;
        loop {
            let some = self.from.some()?;
            if some.is_empty() {
                break;
            }
            let Some(raw) = Cursor::new(some).take::<Raw>() else {
                return Err(self.from.bad(None, "the tar ends in the middle of a head"));
            };
            self.from.used(size_of::<Raw>());
            let all = bytes_of(&raw);
            if all.iter().all(|&byte| byte == 0) {
                if zeros {
                    break;
                }
                zeros = true;
                continue;
            }
            if zeros {
                return Err(self
                    .from
                    .bad(None, "the tar has an empty block in the middle"));
            }
            // The place for the sum counts as eight spaces. All of them together fit into 17 bits.
            let sum = |bytes: &[u8]| bytes.iter().map(|&byte| u64::from(byte)).sum::<u64>();
            let sum = sum(all)
                .saturating_sub(sum(&raw.checksum))
                .saturating_add(sum(&[b' '; 8]));
            if number(&raw.checksum) != Ok(sum) && !wrong!(AnyChecksumWillDo) {
                return Err(self.from.bad(None, "the tar has a damaged head"));
            }
            return Ok(Some(raw));
        }
        self.over = true;
        Ok(None)
    }

    /// What belongs to an extended head.
    fn text(&mut self, raw: &Raw, names: &mut Budget) -> Result<Vec<u8>, Error> {
        let size = number(&raw.size).map_err(|why| self.from.bad(None, why))?;
        if size > LONGEST_HEAD && !wrong!(AnyHeadWillDo) {
            let why = format!("the tar has an extended head of more than {LONGEST_HEAD} bytes");
            return Err(self.from.bad(None, why));
        }
        if !wrong!(HeadsAloneAreFree) {
            names.take(size).map_err(|_| names.too_many())?;
        }
        let mut left = usize::try_from(size).unwrap_or(usize::MAX);
        let mut text = Vec::with_capacity(left);
        while left > 0 {
            let some = self.from.some()?;
            let some = some.get(..left).unwrap_or(some);
            if some.is_empty() {
                return Err(self.from.bad(None, "the tar ends in the middle of a head"));
            }
            text.extend_from_slice(some);
            let n = some.len();
            self.from.used(n);
            left = left.saturating_sub(n);
        }
        self.from.skip(filling(size))?;
        Ok(text)
    }

    fn head(&mut self, raw: &Raw, more: &More, name: Vec<u8>) -> Result<Head, Why> {
        if more.posix.keys().any(|key| key.starts_with(b"GNU.sparse.")) {
            return Err("it's a sparse file, and we can't read those");
        }
        let link = || more.link().unwrap_or(until_zero(&raw.link));
        let what = match raw.kind {
            // Before POSIX only the name said that it's a folder.
            0 if name.ends_with(b"/") => What::Folder,
            0 | b'0' => {
                let size = match more.get(b"size") {
                    Some(size) if !wrong!(TheHeadsOwnSizeCounts) => decimal(size)?,
                    Some(_) | None => number(&raw.size)?,
                };
                self.rest = size.checked_add(filling(size)).ok_or("it's too long")?;
                let at = self.from.place();
                What::File { size, at }
            }
            b'1' => What::Same(link().to_vec()),
            b'2' => match link() {
                [] => return Err("it's a link that leads nowhere"),
                text if text.len() >= LONGEST_PATH => {
                    return Err("it's a link with more text than Linux takes");
                }
                text if text.contains(&0) => return Err("it's a link with a zero in it"),
                text => What::Link(text.into()),
            },
            b'3' => What::Characters(device(raw)?),
            b'4' => What::Blocks(device(raw)?),
            b'5' => What::Folder,
            b'6' => What::Pipe,
            b'S' => return Err("it's a sparse file, and we can't read those"),
            _ => return Err("it's of a kind that we don't know"),
        };
        let attributes = attributes(raw, more, &what)?;
        Ok(Head {
            name,
            attributes,
            what,
        })
    }
}

fn name(raw: &Raw, more: &More) -> Vec<u8> {
    if let Some(long) = more.name() {
        return long.to_vec();
    }
    match (raw.prefix(), until_zero(&raw.name)) {
        ([], name) => name.to_vec(),
        (prefix, name) => [prefix, name].join(&b'/'),
    }
}

fn attributes(raw: &Raw, more: &More, what: &What) -> Result<Attributes, Why> {
    let owner = |key: &[u8], field: &[u8; 8]| {
        let id = more.get(key).map_or_else(|| number(field), decimal)?;
        // The highest number means "nobody" to Linux, and Docker makes root of it.
        let id = u32::try_from(id).ok().filter(|&id| id != u32::MAX);
        id.ok_or("its owner has a number that Linux doesn't have")
    };
    let mut extended = BTreeMap::new();
    for (key, value) in &more.posix {
        if let Some(name) = key.strip_prefix(b"SCHILY.xattr.")
            && !value.is_empty()
        {
            if name.is_empty() || name.len() > EXTENDED.0 || value.len() > EXTENDED.1 {
                return Err("it has an extended attribute that Linux doesn't take");
            }
            extended.insert(name.into(), value.as_slice().into());
        }
    }
    let modified = match more.get(b"mtime") {
        Some(text) => moment(text)?,
        None => (number_or_less(&raw.modified)?.unwrap_or(0), 0),
    };
    Ok(Attributes {
        // Nobody can change that of a link on Linux.
        mode: if matches!(what, What::Link(_)) {
            ANYBODYS
        } else {
            // Old archives also have the kind of the file in there.
            Mode(low_half(number(&raw.mode)? & 0o7777))
        },
        user: Uid(owner(b"uid", &raw.user)?),
        group: Gid(owner(b"gid", &raw.group)?),
        modified: time(modified.0, modified.1),
        extended,
    })
}

/// These seconds since 1970, and billionths. The last second that fits is in the year 2262. Docker makes 1970 of anything
/// later, and so do we.
fn time(seconds: u64, billionths: u32) -> WallTime {
    const SECOND: u64 = 1_000_000_000;
    let last = i64::MAX.unsigned_abs();
    if seconds > last / SECOND {
        return WallTime(0);
    }
    let all = seconds
        .saturating_mul(SECOND)
        .saturating_add(billionths.into());
    WallTime(all.min(last).cast_signed())
}

fn device(raw: &Raw) -> Result<Device, Why> {
    if !raw.is_posix() && (!raw.is_gnu() || wrong!(OnlyPosixHasDevices)) {
        return Err("it's a device without a number");
    }
    let part = |field: &[u8; 8]| u32::try_from(number(field)?).map_err(|_| NO_DEVICE);
    Device::new(part(&raw.major)?, part(&raw.minor)?).ok_or(NO_DEVICE)
}
const NO_DEVICE: Why = "it's a device with a number that Linux doesn't have";

/// What is missing to a whole block.
fn filling(size: u64) -> u64 {
    // 2^64 is a whole number of blocks too.
    size.wrapping_neg() % BLOCK
}
fn until_zero(field: &[u8]) -> &[u8] {
    field.split(|&byte| byte == 0).next().unwrap_or_default()
}

/// A number as a head has it: in octal digits, or in binary if it doesn't fit.
fn number(field: &[u8]) -> Result<u64, Why> {
    number_or_less(field)?.ok_or("it has a number below zero")
}
/// `None` is below zero.
fn number_or_less(field: &[u8]) -> Result<Option<u64>, Why> {
    const NONE: Why = "it has a number that is none";
    match field.first() {
        // The first bit says that it's binary, and the second one is the sign. The byte that counts least is the last.
        Some(0x80..) if !wrong!(EveryNumberIsOctal) => {
            let mut from = Cursor::new(field);
            let low = field.len().checked_sub(size_of::<u64>()).ok_or(NONE)?;
            let high = from.bytes(low).ok_or(NONE)?;
            let low = from.take::<u64>().ok_or(NONE)?.swap_bytes();
            match high {
                // The mark is in these eight bytes.
                [] if low & SIGN != 0 => Ok(None),
                [] => Ok(Some(low & !MARK)),
                [0x80, zeros @ ..] if zeros.iter().all(|&byte| byte == 0) => Ok(Some(low)),
                [first, ..] if first & 0xc0 == 0xc0 => Ok(None),
                _ => Err("it has a number that is too large"),
            }
        }
        _ => {
            let digits = field.trim_ascii_start();
            let end = digits.iter().position(|byte| !byte.is_ascii_digit());
            let (digits, rest) = digits
                .split_at_checked(end.unwrap_or(digits.len()))
                .ok_or(NONE)?;
            if !rest.iter().all(|byte| matches!(byte, 0 | b' ')) {
                return Err(NONE);
            }
            if digits.is_empty() {
                return Ok(Some(0));
            }
            let text = str::from_utf8(digits).map_err(|_| NONE)?;
            u64::from_str_radix(text, 8).map(Some).map_err(|_| NONE)
        }
    }
}
const MARK: u64 = 1 << 63;
const SIGN: u64 = 1 << 62;

/// A number as an extended head has it.
fn decimal(text: &[u8]) -> Result<u64, Why> {
    const NONE: Why = "its extended head has a number that is none";
    if !text.iter().all(u8::is_ascii_digit) {
        return Err(NONE);
    }
    let text = str::from_utf8(text).map_err(|_| NONE)?;
    text.parse().map_err(|_| NONE)
}
/// Seconds and billionths, as in `1766534400.25`. Whatever is below zero is zero.
fn moment(text: &[u8]) -> Result<(u64, u32), Why> {
    let (below, text) = match text.strip_prefix(b"-") {
        Some(text) => (true, text),
        None => (false, text),
    };
    let mut parts = text.splitn(2, |&byte| byte == b'.');
    let seconds = decimal(parts.next().unwrap_or_default())?;
    let fraction = parts.next().unwrap_or_default();
    decimal(fraction).or_else(|why| if fraction.is_empty() { Ok(0) } else { Err(why) })?;
    let digits = fraction.iter().chain(std::iter::repeat(&b'0')).take(9);
    let billionths = digits.fold(0u32, |all, &digit| {
        // Nine digits always fit.
        let digit = digit.saturating_sub(b'0');
        all.saturating_mul(10).saturating_add(digit.into())
    });
    Ok(if below { (0, 0) } else { (seconds, billionths) })
}

/// The lines of an extended head: `LENGTH KEY=VALUE` and a line's end. The length counts all of that. If a key comes
/// twice, the last one counts.
fn posix(text: &[u8]) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, Why> {
    const NONE: Why = "the tar has an extended head that nobody can read";
    let mut all = BTreeMap::new();
    let mut from = Cursor::new(text);
    while !from.is_empty() {
        let len = from.rest().split(|&byte| byte == b' ').next();
        let len = len.filter(|it| !it.is_empty()).ok_or(NONE)?;
        let line = decimal(len).map_err(|_| NONE)?;
        let line = from
            .bytes(usize::try_from(line).map_err(|_| NONE)?)
            .ok_or(NONE)?;
        let line = line.strip_prefix(len).ok_or(NONE)?;
        let line = line
            .strip_prefix(b" ")
            .and_then(|it| it.strip_suffix(b"\n"));
        let mut parts = line.ok_or(NONE)?.splitn(2, |&byte| byte == b'=');
        let (Some(key), Some(value)) = (parts.next(), parts.next()) else {
            return Err(NONE);
        };
        if key.is_empty() || key.contains(&0) {
            return Err(NONE);
        }
        all.insert(key.to_vec(), value.to_vec());
    }
    Ok(all)
}

//! A layer comes out of its packing. Somebody else has written the file, so every number in it is checked, and it can't
//! ask for more memory or give more bytes than it may.
use crate::{
    Digest, Error, Layer, Packed, Step, Watch, digest::Hash, error::excerpt, go_on, store::disk,
};
use carrick_wire::{Cursor, Record, wrong};
use miniz_oxide::{
    DataFormat, MZFlush, MZStatus,
    inflate::stream::{InflateState, inflate},
};
use std::{
    fmt,
    fs::File,
    io::{self, BufRead, BufReader, ErrorKind, Read},
};

/// So much of a tar is in memory at a time. It's a multiple of a tar's blocks, so none of them is ever cut in two.
const PIECE: usize = 128 << 10;
/// How many bytes may still come out of an image's layers, and who can stop that. It goes from one layer to the next.
pub(crate) struct Allowed<'a> {
    left: u64,
    most: u64,
    watch: Watch<'a>,
}

impl fmt::Debug for Allowed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut it = f.debug_struct("Allowed");
        it.field("left", &self.left).finish_non_exhaustive()
    }
}

impl<'a> Allowed<'a> {
    pub(crate) fn new(most: u64, watch: Watch<'a>) -> Allowed<'a> {
        Allowed {
            left: most,
            most,
            watch,
        }
    }
    /// May it go on, at this byte of a layer's tar?
    pub(crate) fn ask(&mut self, layer: &Digest, bytes: u64) -> Result<(), Error> {
        go_on(self.watch, Step::Unpacks { layer, bytes })
    }
    fn take(&mut self, n: usize) -> Result<(), Error> {
        let n = u64::try_from(n).unwrap_or(u64::MAX);
        match self.left.checked_sub(n) {
            Some(left) => self.left = left,
            None if wrong!(UnpacksForEver) => {}
            None => {
                return Err(Error::TooBig {
                    what: "the unpacked image",
                    most: self.most,
                });
            }
        }
        Ok(())
    }
}

/// A layer's tar, one piece after the other. Its digest is taken on the way, and [`finish`](Unpacked::finish) compares
/// it with what the image's settings say.
pub(crate) struct Unpacked<'a> {
    layer: &'a Layer,
    from: Packing<'a>,
    piece: Vec<u8>,
    /// How many bytes of the piece are the tar's, and how many of them somebody has used.
    len: usize,
    used: usize,
    /// How many bytes of the tar somebody has used.
    place: u64,
    hash: Hash,
    /// Then some bytes are lost, and what comes next isn't where it seems to be.
    failed: bool,
}

impl fmt::Debug for Unpacked<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut it = f.debug_struct("Unpacked");
        it.field("layer", &self.layer).field("place", &self.place);
        it.finish_non_exhaustive()
    }
}

impl<'a> Unpacked<'a> {
    pub(crate) fn new(layer: &'a Layer, allowed: Allowed<'a>) -> Result<Unpacked<'a>, Error> {
        let from = Source {
            file: BufReader::with_capacity(PIECE, layer.open()?),
            layer,
            allowed,
            unpacked: 0,
            failed: None,
        };
        let from = Packing::new(from, layer.packed()).ok_or_else(|| Error::BadLayer {
            layer: layer.digest().clone(),
            name: None,
            why: "it's packed with zstd, and carrick can't unpack that yet".into(),
        })?;
        Ok(Unpacked {
            layer,
            from,
            piece: vec![0; PIECE],
            len: 0,
            used: 0,
            place: 0,
            hash: Hash::default(),
            failed: false,
        })
    }

    /// What is wrong with this layer, and where if there is a name.
    pub(crate) fn bad(&self, name: Option<&[u8]>, why: impl Into<String>) -> Error {
        Error::BadLayer {
            layer: self.layer.digest().clone(),
            name: name.map(|it| excerpt(&String::from_utf8_lossy(it))),
            why: why.into(),
        }
    }

    /// May it go on?
    pub(crate) fn ask(&mut self) -> Result<(), Error> {
        self.from.source().ask()
    }

    /// The bytes that come next. There are none only at the end, and a whole number of a tar's blocks if the tar has so
    /// many.
    pub(crate) fn some(&mut self) -> Result<&[u8], Error> {
        if self.used == self.len {
            self.fill()?;
        }
        Ok(self.piece.get(self.used..self.len).unwrap_or_default())
    }
    /// Of those bytes, this many are done with.
    pub(crate) fn used(&mut self, n: usize) {
        let n = n.min(self.len.saturating_sub(self.used));
        self.used = self.used.saturating_add(n);
        self.place = self
            .place
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    /// How far into the tar the next byte is.
    pub(crate) fn place(&self) -> u64 {
        self.place
    }

    /// Goes past this many bytes, and says how many there were.
    pub(crate) fn skip(&mut self, n: u64) -> Result<u64, Error> {
        let mut left = n;
        while left > 0 {
            let some = self.some()?.len();
            if some == 0 {
                break;
            }
            let some = some.min(usize::try_from(left).unwrap_or(usize::MAX));
            self.used(some);
            left = left.saturating_sub(u64::try_from(some).unwrap_or(u64::MAX));
        }
        Ok(n.saturating_sub(left))
    }

    /// Reads what is left, so that every byte has been looked at, and says how much may still come from other layers.
    pub(crate) fn finish(mut self) -> Result<Allowed<'a>, Error> {
        self.skip(u64::MAX)?;
        let got = std::mem::take(&mut self.hash).digest();
        let wanted = self.layer.unpacked();
        if got != *wanted && !wrong!(AnyTarWillDo) {
            let why = format!("unpacked it is {got}, and the image's settings say {wanted}");
            return Err(self.bad(None, why));
        }
        Ok(self.from.into_source().allowed)
    }

    /// The next piece, as large as it may be unless the tar ends. After an error there is none any more.
    fn fill(&mut self) -> Result<(), Error> {
        if self.failed && !wrong!(GoesOnAfterAnError) {
            return Err(Error::Stopped);
        }
        self.failed = true;
        (self.used, self.len) = (0, 0);
        let mut len = 0usize;
        while let Some(room) = self.piece.get_mut(len..).filter(|it| !it.is_empty()) {
            let n = match self.from.read(room) {
                Ok(0) => break,
                Ok(n) => n,
                Err(why) => {
                    return Err(match self.from.source().failed.take() {
                        Some(_) if wrong!(TheDiskIsNeverToBlame) => self.bad(None, "it's damaged"),
                        Some(why) => why,
                        None if why.kind() == ErrorKind::UnexpectedEof => {
                            self.bad(None, "its file ends too early")
                        }
                        None => self.bad(None, excerpt(&why.to_string())),
                    });
                }
            };
            // Before anybody sees them.
            self.from.source().gave(n)?;
            len = len.saturating_add(n);
        }
        if !wrong!(NobodyAsksHere) {
            self.from.source().ask()?;
        }
        self.hash.add(self.piece.get(..len).unwrap_or_default());
        self.len = len;
        self.failed = false;
        Ok(())
    }
}

/// The layer's file, and how much may come out of it. It keeps what really went wrong, because an unpacker makes words of its
/// own out of that.
struct Source<'a> {
    file: BufReader<File>,
    layer: &'a Layer,
    allowed: Allowed<'a>,
    /// How many bytes of the tar have come out.
    unpacked: u64,
    failed: Option<Error>,
}

impl Source<'_> {
    /// May it go on? Somebody waits for that, whether anything comes out of the file or not.
    fn ask(&mut self) -> Result<(), Error> {
        self.allowed.ask(self.layer.digest(), self.unpacked)
    }
    /// So many bytes of the tar more.
    fn gave(&mut self, n: usize) -> Result<(), Error> {
        self.unpacked = self
            .unpacked
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        self.allowed.take(n)
    }
    /// The bytes that come next. There are none only at the end.
    fn some(&mut self) -> io::Result<&[u8]> {
        if self.file.buffer().is_empty() && !wrong!(NobodyAsksForNothing) {
            self.ask().map_err(|why| self.keep(why))?;
        }
        while let Err(why) = self.file.fill_buf() {
            if why.kind() != ErrorKind::Interrupted {
                let why = disk("read", self.layer.file())(why);
                return Err(self.keep(why));
            }
        }
        Ok(self.file.buffer())
    }
    fn keep(&mut self, why: Error) -> io::Error {
        self.failed = Some(why);
        io::Error::other("the reason is in `failed`")
    }
    fn used(&mut self, n: usize) {
        self.file.consume(n);
    }
    fn skip(&mut self, n: u64) -> io::Result<()> {
        let mut left = n;
        while left > 0 {
            let some = self.some()?.len();
            if some == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            let some = some.min(usize::try_from(left).unwrap_or(usize::MAX));
            self.used(some);
            left = left.saturating_sub(u64::try_from(some).unwrap_or(u64::MAX));
        }
        Ok(())
    }
    /// Goes past the next zero.
    fn skip_text(&mut self) -> io::Result<()> {
        loop {
            let some = self.some()?;
            if some.is_empty() {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            let zero = some.iter().position(|&byte| byte == 0);
            let n = zero.map_or(some.len(), |at| at.saturating_add(1));
            self.used(n);
            if zero.is_some() {
                return Ok(());
            }
        }
    }
    /// A few bytes that mean something. They may lie in two pieces of the file.
    fn record<T: Record, const N: usize>(&mut self) -> io::Result<T> {
        let mut bytes = [0; N];
        self.read_exact(&mut bytes)?;
        let record = Cursor::new(&bytes).take();
        record.ok_or_else(|| ErrorKind::UnexpectedEof.into())
    }
}

impl Read for Source<'_> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        let mut some = self.some()?;
        let n = some.read(to)?;
        self.used(n);
        Ok(n)
    }
}

enum Packing<'a> {
    Plain(Source<'a>),
    Gzip(Gunzip<'a>),
}

impl<'a> Packing<'a> {
    /// `None` if we can't unpack this.
    fn new(from: Source<'a>, packed: Packed) -> Option<Packing<'a>> {
        match packed {
            Packed::Plain => Some(Packing::Plain(from)),
            Packed::Gzip => Some(Packing::Gzip(Gunzip {
                from,
                state: InflateState::new_boxed(DataFormat::Raw),
                within: false,
                any: false,
            })),
            Packed::Zstd if wrong!(ZstdIsATarToo) => Some(Packing::Plain(from)),
            Packed::Zstd => None,
        }
    }
    fn source(&mut self) -> &mut Source<'a> {
        match self {
            Packing::Plain(from) => from,
            Packing::Gzip(it) => &mut it.from,
        }
    }
    fn into_source(self) -> Source<'a> {
        match self {
            Packing::Plain(from) => from,
            Packing::Gzip(it) => it.from,
        }
    }
    /// At least one byte, unless the end has come.
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        match self {
            Packing::Plain(from) => from.read(to),
            Packing::Gzip(it) => it.read(to),
        }
    }
}

carrick_wire::record! {
    /// RFC 1952, 2.3.
    struct GzipHead { magic: [u8; 2], method: u8, flags: u8, _time: [u8; 4], _extra_flags: u8, _system: u8 }
    /// What stands behind each member: a CRC-32 and the length.
    struct GzipTail { _crc: u32, _len: u32 }
}

/// A gzip file: one member after the other, and together they are the tar.
///
/// It doesn't look at the CRC of a member, because the digest of the whole tar says more.
struct Gunzip<'a> {
    from: Source<'a>,
    state: Box<InflateState>,
    /// Between the head of a member and its end.
    within: bool,
    /// There was a member.
    any: bool,
}

impl Gunzip<'_> {
    const HEADER_CRC: u8 = 1 << 1;
    const EXTRA: u8 = 1 << 2;
    const NAME: u8 = 1 << 3;
    const COMMENT: u8 = 1 << 4;
    const RESERVED: u8 = 7 << 5;

    fn head(&mut self) -> io::Result<()> {
        let head: GzipHead = self.from.record::<_, { size_of::<GzipHead>() }>()?;
        if head.magic != [0x1f, 0x8b] || head.method != 8 || head.flags & Self::RESERVED != 0 {
            return Err(io::Error::other("this isn't gzip"));
        }
        if head.flags & Self::EXTRA != 0 {
            let len: u16 = self.from.record::<_, { size_of::<u16>() }>()?;
            self.from.skip(len.into())?;
        }
        for text in [Self::NAME, Self::COMMENT] {
            if head.flags & text != 0 {
                self.from.skip_text()?;
            }
        }
        if head.flags & Self::HEADER_CRC != 0 {
            let _crc: u16 = self.from.record::<_, { size_of::<u16>() }>()?;
        }
        Ok(())
    }

    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        loop {
            if !self.within {
                if self.any && (self.from.some()?.is_empty() || wrong!(OnlyTheFirstMember)) {
                    return Ok(0);
                }
                self.head()?;
                self.state.reset(DataFormat::Raw);
                (self.within, self.any) = (true, true);
            }
            let some = self.from.some()?;
            let ends = some.is_empty();
            let done = inflate(&mut self.state, some, to, MZFlush::None);
            self.from.used(done.bytes_consumed);
            if done.status == Ok(MZStatus::StreamEnd) {
                let _tail: GzipTail = self.from.record::<_, { size_of::<GzipTail>() }>()?;
                self.within = false;
            } else if done.bytes_consumed == 0 && done.bytes_written == 0 {
                return Err(if ends {
                    ErrorKind::UnexpectedEof.into()
                } else {
                    io::Error::other("its gzip is damaged")
                });
            }
            if done.bytes_written > 0 {
                return Ok(done.bytes_written);
            }
        }
    }
}

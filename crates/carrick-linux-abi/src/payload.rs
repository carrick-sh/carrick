//! Launch payload shared by host and guest.
//!
//! Layout (all little-endian):
//! - `args_count: u32`
//! - `args_bytes: u32`
//! - `env_count: u32`
//! - `env_bytes: u32`
//! - `program_bytes: u32`
//! - `args`: `args_count` NUL-terminated byte strings totaling `args_bytes`
//! - `env`: `env_count` NUL-terminated byte strings totaling `env_bytes`
//! - `program`: `program_bytes` raw executable bytes

const HEADER_LEN: usize = 20;

/// Why encoding or decoding a [`Payload`] failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadError {
    BufferTooSmall { needed: usize, available: usize },
    Truncated,
    TrailingBytes { extra: usize },
    EmbeddedNul,
    MalformedStrings,
    LengthOverflow,
}

/// A list of byte strings with no embedded NUL bytes, shared between host and guest.
#[derive(Clone, Copy, Debug)]
pub struct Strings<'a>(StringsKind<'a>);

#[derive(Clone, Copy, Debug)]
enum StringsKind<'a> {
    Packed { bytes: &'a [u8], count: u32 },
    List(&'a [&'a [u8]]),
}

impl<'a> Strings<'a> {
    pub const EMPTY: Strings<'static> = Strings(StringsKind::Packed {
        bytes: &[],
        count: 0,
    });

    /// Wraps a slice of byte strings for encoding. Rejects embedded NULs and sizes over `u32::MAX`.
    pub fn from_list(items: &'a [&'a [u8]]) -> Result<Strings<'a>, PayloadError> {
        let _count = u32::try_from(items.len()).map_err(|_| PayloadError::LengthOverflow)?;
        let mut total = 0usize;
        for item in items {
            if item.contains(&0) {
                return Err(PayloadError::EmbeddedNul);
            }
            let with_nul = item
                .len()
                .checked_add(1)
                .ok_or(PayloadError::LengthOverflow)?;
            total = total
                .checked_add(with_nul)
                .ok_or(PayloadError::LengthOverflow)?;
        }
        let _bytes = u32::try_from(total).map_err(|_| PayloadError::LengthOverflow)?;
        Ok(Strings(StringsKind::List(items)))
    }

    fn from_packed(bytes: &'a [u8], count: u32) -> Result<Strings<'a>, PayloadError> {
        if count == 0 {
            if !bytes.is_empty() {
                return Err(PayloadError::MalformedStrings);
            }
            return Ok(Strings(StringsKind::Packed { bytes, count: 0 }));
        }
        if bytes.last() != Some(&0) {
            return Err(PayloadError::MalformedStrings);
        }
        let mut seen = 0u32;
        for &b in bytes {
            if b == 0 {
                seen = seen.checked_add(1).ok_or(PayloadError::MalformedStrings)?;
            }
        }
        if seen != count {
            return Err(PayloadError::MalformedStrings);
        }
        Ok(Strings(StringsKind::Packed { bytes, count }))
    }

    pub fn len(&self) -> usize {
        match self.0 {
            StringsKind::Packed { count, .. } => usize::try_from(count).unwrap_or(usize::MAX),
            StringsKind::List(items) => items.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of encoded bytes, including one trailing NUL per string.
    pub fn encoded_len(&self) -> Result<usize, PayloadError> {
        match self.0 {
            StringsKind::Packed { bytes, .. } => Ok(bytes.len()),
            StringsKind::List(items) => {
                let mut total = 0usize;
                for item in items {
                    let with_nul = item
                        .len()
                        .checked_add(1)
                        .ok_or(PayloadError::LengthOverflow)?;
                    total = total
                        .checked_add(with_nul)
                        .ok_or(PayloadError::LengthOverflow)?;
                }
                Ok(total)
            }
        }
    }

    pub fn iter(&self) -> StringsIter<'a> {
        match self.0 {
            StringsKind::Packed { bytes, .. } => StringsIter(IterKind::Packed(bytes)),
            StringsKind::List(items) => StringsIter(IterKind::List(items)),
        }
    }

    fn write_to(&self, out: &mut [u8]) -> Result<(), PayloadError> {
        match self.0 {
            StringsKind::Packed { bytes, .. } => {
                let available = out.len();
                let dst = out
                    .get_mut(..bytes.len())
                    .ok_or(PayloadError::BufferTooSmall {
                        needed: bytes.len(),
                        available,
                    })?;
                dst.copy_from_slice(bytes);
                Ok(())
            }
            StringsKind::List(items) => {
                let available = out.len();
                let mut pos = 0usize;
                for item in items {
                    if item.contains(&0) {
                        return Err(PayloadError::EmbeddedNul);
                    }
                    let end = pos
                        .checked_add(item.len())
                        .ok_or(PayloadError::LengthOverflow)?;
                    let next = end.checked_add(1).ok_or(PayloadError::LengthOverflow)?;
                    let dst = out.get_mut(pos..end).ok_or(PayloadError::BufferTooSmall {
                        needed: next,
                        available,
                    })?;
                    dst.copy_from_slice(item);
                    let nul = out.get_mut(end).ok_or(PayloadError::BufferTooSmall {
                        needed: next,
                        available,
                    })?;
                    *nul = 0;
                    pos = next;
                }
                Ok(())
            }
        }
    }
}

impl PartialEq for Strings<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl Eq for Strings<'_> {}

/// Iterator yielding each string without its trailing NUL byte.
#[derive(Clone, Copy, Debug)]
pub struct StringsIter<'a>(IterKind<'a>);

#[derive(Clone, Copy, Debug)]
enum IterKind<'a> {
    Packed(&'a [u8]),
    List(&'a [&'a [u8]]),
}

impl<'a> Iterator for StringsIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        match &mut self.0 {
            IterKind::Packed(rest) => {
                let nul = rest.iter().position(|&b| b == 0)?;
                let item = rest.get(..nul)?;
                let after = nul.checked_add(1)?;
                *rest = rest.get(after..)?;
                Some(item)
            }
            IterKind::List(items) => {
                let (first, tail) = items.split_first()?;
                *items = tail;
                Some(*first)
            }
        }
    }
}

/// The launch payload passed to the Linux personality.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payload<'a> {
    pub args: Strings<'a>,
    pub env: Strings<'a>,
    pub program: &'a [u8],
}

impl<'a> Payload<'a> {
    /// Total encoded byte length of this payload.
    pub fn encoded_len(&self) -> Result<usize, PayloadError> {
        let args_len = self.args.encoded_len()?;
        let env_len = self.env.encoded_len()?;
        let _ = u32::try_from(self.args.len()).map_err(|_| PayloadError::LengthOverflow)?;
        let _ = u32::try_from(args_len).map_err(|_| PayloadError::LengthOverflow)?;
        let _ = u32::try_from(self.env.len()).map_err(|_| PayloadError::LengthOverflow)?;
        let _ = u32::try_from(env_len).map_err(|_| PayloadError::LengthOverflow)?;
        let _ = u32::try_from(self.program.len()).map_err(|_| PayloadError::LengthOverflow)?;
        HEADER_LEN
            .checked_add(args_len)
            .and_then(|n| n.checked_add(env_len))
            .and_then(|n| n.checked_add(self.program.len()))
            .ok_or(PayloadError::LengthOverflow)
    }

    /// Encodes `self` into `out` and returns the number of bytes written.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, PayloadError> {
        let args_count =
            u32::try_from(self.args.len()).map_err(|_| PayloadError::LengthOverflow)?;
        let args_len = self.args.encoded_len()?;
        let args_bytes = u32::try_from(args_len).map_err(|_| PayloadError::LengthOverflow)?;
        let env_count = u32::try_from(self.env.len()).map_err(|_| PayloadError::LengthOverflow)?;
        let env_len = self.env.encoded_len()?;
        let env_bytes = u32::try_from(env_len).map_err(|_| PayloadError::LengthOverflow)?;
        let program_bytes =
            u32::try_from(self.program.len()).map_err(|_| PayloadError::LengthOverflow)?;

        let total = HEADER_LEN
            .checked_add(args_len)
            .and_then(|n| n.checked_add(env_len))
            .and_then(|n| n.checked_add(self.program.len()))
            .ok_or(PayloadError::LengthOverflow)?;

        let available = out.len();
        let buf = out.get_mut(..total).ok_or(PayloadError::BufferTooSmall {
            needed: total,
            available,
        })?;

        put_u32(buf, 0, args_count)?;
        put_u32(buf, 4, args_bytes)?;
        put_u32(buf, 8, env_count)?;
        put_u32(buf, 12, env_bytes)?;
        put_u32(buf, 16, program_bytes)?;

        let env_start = HEADER_LEN
            .checked_add(args_len)
            .ok_or(PayloadError::LengthOverflow)?;
        let prog_start = env_start
            .checked_add(env_len)
            .ok_or(PayloadError::LengthOverflow)?;

        let args_dst = buf
            .get_mut(HEADER_LEN..env_start)
            .ok_or(PayloadError::LengthOverflow)?;
        self.args.write_to(args_dst)?;

        let env_dst = buf
            .get_mut(env_start..prog_start)
            .ok_or(PayloadError::LengthOverflow)?;
        self.env.write_to(env_dst)?;

        let prog_dst = buf
            .get_mut(prog_start..total)
            .ok_or(PayloadError::LengthOverflow)?;
        prog_dst.copy_from_slice(self.program);

        Ok(total)
    }

    /// Decodes a payload written by [`Payload::write`], rejecting truncation and trailing bytes.
    pub fn read(bytes: &'a [u8]) -> Result<Payload<'a>, PayloadError> {
        let header = bytes.get(..HEADER_LEN).ok_or(PayloadError::Truncated)?;
        let args_count = get_u32(header, 0)?;
        let args_len =
            usize::try_from(get_u32(header, 4)?).map_err(|_| PayloadError::LengthOverflow)?;
        let env_count = get_u32(header, 8)?;
        let env_len =
            usize::try_from(get_u32(header, 12)?).map_err(|_| PayloadError::LengthOverflow)?;
        let prog_len =
            usize::try_from(get_u32(header, 16)?).map_err(|_| PayloadError::LengthOverflow)?;

        let env_start = HEADER_LEN
            .checked_add(args_len)
            .ok_or(PayloadError::LengthOverflow)?;
        let prog_start = env_start
            .checked_add(env_len)
            .ok_or(PayloadError::LengthOverflow)?;
        let total = prog_start
            .checked_add(prog_len)
            .ok_or(PayloadError::LengthOverflow)?;

        if bytes.len() < total {
            return Err(PayloadError::Truncated);
        }
        if bytes.len() > total {
            let extra = bytes
                .len()
                .checked_sub(total)
                .ok_or(PayloadError::LengthOverflow)?;
            return Err(PayloadError::TrailingBytes { extra });
        }

        let args_raw = bytes
            .get(HEADER_LEN..env_start)
            .ok_or(PayloadError::Truncated)?;
        let env_raw = bytes
            .get(env_start..prog_start)
            .ok_or(PayloadError::Truncated)?;
        let program = bytes
            .get(prog_start..total)
            .ok_or(PayloadError::Truncated)?;

        let args = Strings::from_packed(args_raw, args_count)?;
        let env = Strings::from_packed(env_raw, env_count)?;

        Ok(Payload { args, env, program })
    }
}

fn get_u32(bytes: &[u8], offset: usize) -> Result<u32, PayloadError> {
    let end = offset.checked_add(4).ok_or(PayloadError::LengthOverflow)?;
    let raw: [u8; 4] = bytes
        .get(offset..end)
        .ok_or(PayloadError::Truncated)?
        .try_into()
        .map_err(|_| PayloadError::Truncated)?;
    Ok(u32::from_le_bytes(raw))
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) -> Result<(), PayloadError> {
    let end = offset.checked_add(4).ok_or(PayloadError::LengthOverflow)?;
    let available = bytes.len();
    let dst = bytes
        .get_mut(offset..end)
        .ok_or(PayloadError::BufferTooSmall {
            needed: end,
            available,
        })?;
    dst.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

//! What the host hands over to start a program: its features, its arguments, its environment, and the program itself.
use crate::{Features, features::FeatureWord};
use carrick_wire::{Cursor, Writer, index, record, wrong};
use core::{ffi::CStr, iter};

record! {
    /// Then come the arguments and the environment, each with its zero, and then the program. Nothing
    /// follows that.
    ///
    /// Bare: `args`, `env` and `program_len` are counts, as the host has written them.
    struct Head {
        args: u32,
        env: u32,
        features: FeatureWord,
        program_len: u64,
    }
}

/// One definition for both sides. Two payloads that say the same have the same bytes.
///
/// Bare: `args` and `env` are counts of strings, and `program` is a whole file.
#[derive(Clone, Copy, Debug)]
pub struct Payload<'a> {
    /// At the first argument. There are as many as `args` and `env` say.
    strings: Cursor<'a>,
    args: u32,
    env: u32,
    /// What the program and its children have of Linux.
    pub features: Features,
    /// Nobody has looked at it: that's for [`Program::parse`](crate::Program::parse).
    pub program: &'a [u8],
}
impl<'a> Payload<'a> {
    /// `None` if anything is missing or left over, or if no [`Features`] are like that. Every number may be wrong, and that costs no more than
    /// to look through `from` once.
    ///
    /// Bare: the host's bytes, and this makes the type of them.
    pub fn read(from: &'a [u8]) -> Option<Payload<'a>> {
        let mut at = Cursor::new(from);
        let head: Head = at.take()?;
        let features = head.features.features()?;
        let strings = at;
        // Each has a byte at least, so this ends with `from`, whatever the numbers say.
        for _ in (0..head.args).chain(0..head.env) {
            at.text()?;
        }
        let program = at.bytes(index(head.program_len))?;
        let all = at.is_empty() || wrong!(LeftOverPasses);
        all.then_some(Payload {
            strings,
            args: head.args,
            env: head.env,
            features,
            program,
        })
    }
    pub fn args(&self) -> impl Iterator<Item = &'a CStr> + use<'a> {
        self.strings().take(places(self.args))
    }
    pub fn env(&self) -> impl Iterator<Item = &'a CStr> + use<'a> {
        self.strings()
            .skip(places(self.args))
            .take(places(self.env))
    }
    /// The arguments, the environment, and whatever else has a zero behind it.
    fn strings(&self) -> impl Iterator<Item = &'a CStr> + use<'a> {
        let mut at = self.strings;
        iter::from_fn(move || at.text())
    }
    /// How many bytes [`write`](Payload::write) needs. `None` if there is no such number. It doesn't look at
    /// how many strings there are, and `write` does.
    ///
    /// Bare: a file's bytes, and a count of bytes.
    pub fn len(args: &[&CStr], env: &[&CStr], program: &[u8]) -> Option<usize> {
        let strings = args.iter().chain(env);
        let mut lens = strings.map(|text| text.to_bytes_with_nul().len());
        let front = size_of::<Head>().checked_add(program.len())?;
        lens.try_fold(front, usize::checked_add)
    }
    /// Returns how much it has written. `None` if there's no room for all of it, or no payload can hold
    /// that much.
    ///
    /// Bare: a file's bytes, room for the payload's, and a count of bytes.
    pub fn write(
        features: Features,
        args: &[&CStr],
        env: &[&CStr],
        program: &[u8],
        into: &mut [u8],
    ) -> Option<usize> {
        let mut to = Writer::new(into);
        to.put(&Head {
            args: args.len().try_into().ok()?,
            env: env.len().try_into().ok()?,
            features: features.into(),
            program_len: program.len().try_into().ok()?,
        })?;
        for text in args.iter().chain(env) {
            to.text(text)?;
        }
        to.bytes(program)?;
        Some(to.len())
    }
}
/// Bare: the same count, for an iterator.
fn places(n: u32) -> usize {
    index(n.into())
}

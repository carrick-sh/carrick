//! What an address is called.
use crate::{BadImage, Call, KernelImage, KernelVa};
use addr2line::{Context, LookupResult};
use carrick_wire::wrong;
use gimli::{Dwarf, EndianArcSlice, LittleEndian, SectionId};
use std::{collections::BTreeMap, fmt, sync::Arc};

/// The names and lines in a kernel's file. With them two kernels can be compared, whose addresses all differ.
pub struct Names {
    /// Nothing in a shipped kernel.
    lines: Context<EndianArcSlice<LittleEndian>>,
    /// Each name of the file by where it begins, and how long that is. Assembly's names have no length.
    symbols: BTreeMap<u64, (u64, String)>,
}
/// One function at a place.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Named {
    /// With all of its types. A file with lines has only the function's own name here, and [`Line::file`] says whose it is. One without them has the
    /// whole path.
    pub function: String,
    /// `None` if the file has no lines. A shipped kernel has none.
    pub line: Option<Line>,
}
impl Named {
    /// The function's name without its types.
    pub fn short(&self) -> &str {
        // Without lines it's a path, and that may begin with a type.
        let end = self.function.find('<').filter(|at| *at > 0);
        end.and_then(|end| self.function.get(..end))
            .unwrap_or(&self.function)
    }
    /// Whether the source has it in this file, or below this folder. It's enough to say how that begins, from the crate's own folder on.
    pub fn is_in(&self, place: &str) -> bool {
        let line = self.line.as_ref();
        line.is_some_and(|line| line.in_the_tree().starts_with(place))
    }
}
/// The short name, and where the source has it.
impl fmt::Display for Named {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.short())?;
        match &self.line {
            Some(line) => write!(f, " ({}:{})", line.in_the_tree(), line.line),
            None => Ok(()),
        }
    }
}
impl Line {
    /// The file from its crate's folder on. So two builds on two machines say the same, and nobody hears where that was.
    fn in_the_tree(&self) -> &str {
        let ours = self.file.rsplit_once("/crates/");
        ours.map_or(self.file.as_str(), |(_, ours)| ours)
    }
}
/// Where the source has it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Line {
    /// As the compiler has it, so it may be a path on the machine that built the kernel.
    pub file: String,
    /// Bare: a line's number, the first is 1. And 0 is code that belongs to no line.
    pub line: u32,
}
impl Names {
    /// Reads all names. That takes a moment, so whoever needs them keeps them.
    pub fn of(image: &KernelImage<'_>) -> Result<Names, BadImage> {
        let bad = |_| BadImage::NoNames;
        let section = |id: SectionId| {
            let bytes = image.elf.section(id.name()).unwrap_or(&[]);
            Ok::<_, gimli::Error>(EndianArcSlice::new(Arc::from(bytes), LittleEndian))
        };
        let lines = Dwarf::load(section).and_then(Context::from_dwarf);
        let mut symbols = BTreeMap::new();
        for (symbol, name) in image.elf.symbols() {
            let is_code = symbol.is_function() || image.is_code(KernelVa(symbol.at.0));
            // A mapping symbol of arm64, such as `$x`, says what kind of bytes come. Arm's ELF for AArch64, 5.5.4.
            if name.is_empty() || name.starts_with(b"$") || !is_code {
                continue;
            }
            let name = demangled(&String::from_utf8_lossy(name));
            let (at, len) = (symbol.at.0, symbol.len);
            let known = symbols.entry(at).or_insert_with(|| (len, name.clone()));
            // Of several names the longest function's counts.
            if len > known.0 {
                *known = (len, name)
            }
        }
        Ok(Names {
            lines: lines.map_err(bad)?,
            symbols,
        })
    }
    /// Which functions are at this place, from the innermost one out. All but the last have been put into the next one by the compiler. Empty
    /// if nobody knows.
    pub fn at(&self, call: Call) -> Vec<Named> {
        let KernelVa(place) = if wrong!(TheNextLineIsNamed) {
            match call {
                Call::At(at) | Call::BackTo(at) => at,
            }
        } else {
            call.place()
        };
        let functions = self.with_lines(place);
        if !functions.is_empty() {
            return functions;
        }
        let function = self.symbol(place).map(str::to_owned);
        let named = function.map(|function| Named {
            function,
            line: None,
        });
        named.into_iter().collect()
    }
    fn with_lines(&self, place: u64) -> Vec<Named> {
        let mut found = Vec::new();
        // The file has all of it in one, so nothing is ever left to load.
        let LookupResult::Output(Ok(mut frames)) = self.lines.find_frames(place) else {
            return found;
        };
        while let Ok(Some(frame)) = frames.next() {
            let function = frame.function.and_then(|function| {
                let raw = function.raw_name().ok()?;
                Some(demangled(&raw))
            });
            let Some(function) = function.or_else(|| self.symbol(place).map(str::to_owned)) else {
                break;
            };
            let line = frame.location.and_then(|location| {
                let file = location.file?.to_owned();
                let line = location.line.unwrap_or(0);
                Some(Line { file, line })
            });
            found.push(Named { function, line })
        }
        found
    }
    fn symbol(&self, place: u64) -> Option<&str> {
        let (from, (len, name)) = self.symbols.range(..=place).next_back()?;
        let inside = *len == 0 || place.checked_sub(*from)? < *len;
        inside.then_some(name)
    }
}
/// Bare: a name in a file.
fn demangled(name: &str) -> String {
    format!("{:#}", rustc_demangle::demangle(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::made::{CODE_AT, kernel, with_names};

    /// The compiler puts nothing behind a call that never comes back. So where that call would come back to is the next function already.
    #[test]
    fn a_call_belongs_to_whoever_made_it() {
        let file = with_names(&kernel([0x90; 8]), &[("calls", 0, 4), ("behind", 4, 4)]);
        let image = KernelImage::parse(&file).expect("a kernel");
        let names = Names::of(&image).expect("its names");
        let at = |call: Call| {
            let named = names.at(call).into_iter();
            named.map(|named| named.function).collect::<Vec<_>>()
        };
        let border = KernelVa(CODE_AT + 4);
        assert_eq!(at(Call::BackTo(border)), ["calls"], "who made the call");
        assert_eq!(at(Call::At(border)), ["behind"]);
        assert_eq!(at(Call::At(KernelVa(CODE_AT + 8))), [""; 0]);
    }
}

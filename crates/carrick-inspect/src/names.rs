//! What an address is called.
use crate::{BadImage, Call, KernelImage, KernelVa};
use addr2line::{Context, LookupResult};
use carrick_wire::wrong;
use gimli::{
    AttributeValue, DebugInfoOffset, Dwarf, EndianArcSlice, LittleEndian, Reader, SectionId, Unit,
    UnitRef,
    constants::{
        DW_AT_abstract_origin, DW_AT_artificial, DW_AT_decl_file, DW_AT_decl_line, DW_AT_name,
        DW_AT_specification, DW_TAG_subprogram,
    },
};
use std::{collections::BTreeMap, fmt, path::PathBuf, sync::Arc};

type Bytes = EndianArcSlice<LittleEndian>;
/// The names and lines in a kernel's file. With them two kernels can be compared, whose addresses all differ.
pub struct Names {
    /// Nothing in a shipped kernel.
    lines: Context<Bytes>,
    functions: Functions,
    /// Each name of the file by where it begins, and how long that is. Assembly's names have no length.
    symbols: BTreeMap<u64, (u64, String)>,
}
/// One function at a place.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Named {
    /// With all of its types. A file with lines has only the function's own name here, and [`declared`](Named::declared) says whose it is. One without
    /// them has the whole path.
    pub function: String,
    /// Where the source has this function. `None` if the file doesn't say it. A shipped kernel has nothing of the kind.
    pub declared: Option<Line>,
    /// Where the source has what stands at this place. **That may be in another function's file:** the compiler mixes code of several functions, and
    /// then leaves the line as it was. So it never says whose function this is.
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
    /// Whether the source has this function in this file, or below this folder. It's enough to say how that begins, from the crate's own folder on.
    pub fn is_in(&self, place: &str) -> bool {
        let declared = self.declared.as_ref();
        declared.is_some_and(|declared| declared.in_the_tree().starts_with(place))
    }
}
/// The short name, the function's file, and the line there. If the line is in another file, both.
impl fmt::Display for Named {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.short())?;
        let (declared, line) = (self.declared.as_ref(), self.line.as_ref());
        match (declared, line) {
            (Some(own), Some(line)) if own.file != line.file => {
                let (own, there) = (own.in_the_tree(), line.in_the_tree());
                write!(f, " ({own}, with {there}:{})", line.line)
            }
            (_, Some(line)) => write!(f, " ({}:{})", line.in_the_tree(), line.line),
            (Some(own), None) => write!(f, " ({})", own.in_the_tree()),
            (None, None) => Ok(()),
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
        let dwarf = Arc::new(Dwarf::load(section).map_err(bad)?);
        let functions = Functions::of(dwarf.clone()).map_err(bad)?;
        if functions.lack_a_file().map_err(bad)? {
            return Err(BadImage::NoDeclarations);
        }
        let lines = Context::from_arc_dwarf(dwarf);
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
            functions,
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
            declared: None,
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
        let LookupResult::Output(unit) = self.lines.find_dwarf_and_unit(place) else {
            return found;
        };
        while let Ok(Some(frame)) = frames.next() {
            let at = frame.dw_die_offset.zip(unit);
            let at = at.and_then(|(at, unit)| at.to_debug_info_offset(&unit.header));
            let own = at.and_then(|at| self.functions.at(at));
            // Assembly has lines, and no functions.
            let symbol = || Some((self.symbol(place)?.to_owned(), None));
            let Some((function, declared)) = own.or_else(symbol) else {
                break;
            };
            let line = frame.location.and_then(|location| {
                let file = location.file?.to_owned();
                let line = location.line.unwrap_or(0);
                Some(Line { file, line })
            });
            let declared = if wrong!(AFunctionIsWhereItsLineIs) {
                line.clone()
            } else {
                declared
            };
            found.push(Named {
                function,
                declared,
                line,
            })
        }
        found
    }
    fn symbol(&self, place: u64) -> Option<&str> {
        let (from, (len, name)) = self.symbols.range(..=place).next_back()?;
        let inside = *len == 0 || place.checked_sub(*from)? < *len;
        inside.then_some(name)
    }
}
/// What the file says of each function itself, and not of a place in it.
struct Functions {
    dwarf: Arc<Dwarf<Bytes>>,
    /// By where each begins.
    units: BTreeMap<usize, Unit<Bytes>>,
}
impl Functions {
    fn of(dwarf: Arc<Dwarf<Bytes>>) -> Result<Functions, gimli::Error> {
        let (mut units, mut headers) = (BTreeMap::new(), dwarf.units());
        while let Some(header) = headers.next()? {
            let from = header.offset().0;
            units.insert(from, dwarf.unit(header)?);
        }
        Ok(Functions { dwarf, units })
    }
    /// Whether any function of the source has a name and no file. The compiler makes some by itself, on arm64 from code that several functions
    /// share, and marks them. DWARF 5, 2.11. The source has no place for those.
    fn lack_a_file(&self) -> Result<bool, gimli::Error> {
        for unit in self.units.values() {
            let mut all = unit.entries();
            while let Some(one) = all.next_dfs()? {
                let is_named = one.tag() == DW_TAG_subprogram && one.attr(DW_AT_name).is_some();
                let is_of_the_source = is_named && one.attr(DW_AT_artificial).is_none();
                if is_of_the_source && one.attr(DW_AT_decl_file).is_none() {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    /// The name and the place of the function that this entry of the file is for. One that was put into another function only says which it is, and
    /// so may that one again.
    fn at(&self, mut at: DebugInfoOffset) -> Option<(String, Option<Line>)> {
        /// More steps than any compiler makes. A damaged file could go round for ever.
        const STEPS: u32 = 8;
        for _ in 0..if wrong!(NamesTakeOneStep) { 1 } else { STEPS } {
            let (_, unit) = self.units.range(..=at.0).next_back()?;
            let entry = unit.entry(at.to_unit_offset(&unit.header)?).ok()?;
            let unit = UnitRef::new(&self.dwarf, unit);
            if let Some(name) = entry.attr_value(DW_AT_name) {
                let name = unit.attr_string(name).ok()?;
                let name = demangled(&name.to_string_lossy().ok()?);
                let file = entry.attr_value(DW_AT_decl_file);
                let line = entry.attr_value(DW_AT_decl_line);
                let line = line.and_then(|line| line.udata_value()).unwrap_or(0);
                let declared = file
                    .and_then(|file| file_of(&unit, &file))
                    .map(|file| Line {
                        file,
                        line: u32::try_from(line).unwrap_or(0),
                    });
                return Some((name, declared));
            }
            let of = entry
                .attr_value(DW_AT_abstract_origin)
                .or_else(|| entry.attr_value(DW_AT_specification))?;
            at = if let AttributeValue::UnitRef(of) = of {
                of.to_debug_info_offset(&unit.header)?
            } else if let AttributeValue::DebugInfoRef(of) = of {
                of
            } else {
                return None;
            }
        }
        None
    }
}
/// The path of a file that a unit has a number for. DWARF 5, 6.2.4: it begins at its folder, and that one at the unit's.
fn file_of(unit: &UnitRef<'_, Bytes>, number: &AttributeValue<Bytes>) -> Option<String> {
    let AttributeValue::FileIndex(number) = *number else {
        return None;
    };
    let header = unit.line_program.as_ref()?.header();
    let file = header.file(number)?;
    let mut path = PathBuf::new();
    if let Some(from) = &unit.comp_dir {
        path.push(&*from.to_string_lossy().ok()?)
    }
    if let Some(folder) = file.directory(header) {
        path.push(&*unit.attr_string(folder).ok()?.to_string_lossy().ok()?)
    }
    path.push(
        &*unit
            .attr_string(file.path_name())
            .ok()?
            .to_string_lossy()
            .ok()?,
    );
    path.into_os_string().into_string().ok()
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
    /// One that was put into another function says whose copy it is, and that one says where it was declared. Only there is the name.
    #[test]
    fn a_name_may_be_steps_away() {
        use gimli::{Encoding, Format, write};
        let encoding = Encoding {
            format: Format::Dwarf32,
            version: 4,
            address_size: 8,
        };
        let mut dwarf = write::Dwarf::new();
        let unit = write::Unit::new(encoding, write::LineProgram::none());
        let unit = dwarf.units.add(unit);
        let unit = dwarf.units.get_mut(unit);
        let [declared, own, copy] = [(); 3].map(|()| unit.add(unit.root(), DW_TAG_subprogram));
        for (which, what, value) in [
            (
                declared,
                DW_AT_name,
                write::AttributeValue::String(b"far".into()),
            ),
            (
                own,
                DW_AT_specification,
                write::AttributeValue::UnitRef(declared),
            ),
            (
                copy,
                DW_AT_abstract_origin,
                write::AttributeValue::UnitRef(own),
            ),
        ] {
            unit.get_mut(which).set(what, value)
        }
        let functions = written(&mut dwarf).expect("a file's names");
        let unit = functions.units.values().next().expect("one unit");
        let mut all = unit.entries();
        let mut name = None;
        while let Some(one) = all.next_dfs().expect("an entry") {
            if one.attr(DW_AT_abstract_origin).is_some() {
                let at = one.offset().to_debug_info_offset(&unit.header);
                name = functions.at(at.expect("a place"));
            }
        }
        assert_eq!(name, Some(("far".into(), None)), "two steps away");
    }
    /// What somebody reads who gets this as a file.
    fn written(dwarf: &mut gimli::write::Dwarf) -> Result<Functions, gimli::Error> {
        let mut sections = gimli::write::Sections::new(gimli::write::EndianVec::new(LittleEndian));
        dwarf.write(&mut sections).expect("a file's names");
        let read = Dwarf::load(|id| {
            let bytes = sections.get(id).map_or(&[][..], |section| section.slice());
            Ok::<_, gimli::Error>(EndianArcSlice::new(Arc::from(bytes), LittleEndian))
        });
        Functions::of(Arc::new(read?))
    }
    /// An arm64 kernel has functions that the compiler made by itself. Its names are good all the same.
    #[test]
    fn only_a_function_of_the_source_needs_a_file() {
        use gimli::{Encoding, Format, constants::DW_AT_artificial, write};
        let lacks = |is_made: bool| {
            let encoding = Encoding {
                format: Format::Dwarf32,
                version: 4,
                address_size: 8,
            };
            let mut dwarf = write::Dwarf::new();
            let unit = write::Unit::new(encoding, write::LineProgram::none());
            let unit = dwarf.units.add(unit);
            let unit = dwarf.units.get_mut(unit);
            let function = unit.add(unit.root(), DW_TAG_subprogram);
            let function = unit.get_mut(function);
            function.set(DW_AT_name, write::AttributeValue::String(b"shared".into()));
            if is_made {
                function.set(DW_AT_artificial, write::AttributeValue::Flag(true))
            }
            written(&mut dwarf).and_then(|all| all.lack_a_file())
        };
        assert_eq!(lacks(false), Ok(true), "one of the source");
        assert_eq!(lacks(true), Ok(false), "one that the compiler made");
    }
}

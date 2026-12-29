//! Canonical kernel symbol naming (with and without DWARF lines) and upfront symbol validation.
//!
//! - With DWARF lines (`Named.line = Some(line)`): `<in_the_tree>:<function>` (for example
//!   `carrick-sync/src/lock.rs:wait`), keeping file and function together so identical short names
//!   in different files never collapse.
//! - Without DWARF lines (`Named.line = None`): the full demangled symbol path with real generics
//!   intact (nothing is ever cut at `<`). If a demangled name contains a shortened `<...>`, the
//!   raw ELF symbol is used instead.
use carrick_elf::{Elf, Machine};
use carrick_inspect::{Call, Named, Names};
use carrick_machine::KernelVa;
use std::collections::{BTreeMap, BTreeSet};

/// Formats one [`Named`] frame in canonical form, never cutting out generics or file paths.
pub fn format_named(named: &Named, raw_fallback: Option<&str>) -> String {
    if let Some(line) = &named.line {
        if carrick_wire::wrong!(SameShortNameCollapses) {
            return named.function.clone();
        }
        let path = in_the_tree(&line.file);
        return format!("{path}:{}", named.function);
    }

    if carrick_wire::wrong!(NameCutAtAngleBracket)
        && let Some(end) = named.function.find('<').filter(|&at| at > 0)
        && let Some(cut) = named.function.get(..end)
    {
        return cut.to_owned();
    }

    if named.function.contains("<...>")
        && let Some(raw) = raw_fallback
    {
        return raw.to_owned();
    }
    named.function.clone()
}

/// Returns the crate-relative source path from `crates/` onward (matching `carrick-inspect`).
pub(crate) fn in_the_tree(file: &str) -> &str {
    file.rsplit_once("/crates/").map_or(file, |(_, ours)| ours)
}

/// Resolved symbol inventory of a kernel image, used for upfront name checking, suggestions,
/// line-presence detection, and raw-symbol fallback.
#[derive(Clone, Debug, Default)]
pub struct KernelSymbols {
    /// All canonical names present in the kernel.
    known: BTreeSet<String>,
    /// Raw ELF symbol name by start address, for fallback if a demangler shortens to `<...>`.
    raw_by_va: BTreeMap<u64, (u64, String)>,
    /// True if at least one resolved symbol in the kernel carries DWARF line information.
    has_lines: bool,
}

/// Whether a kernel symbol inventory carries DWARF source-line information.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinePresence {
    /// DWARF line information is present (`<file>:<function>` names and `lock:::waits` work).
    WithLines,
    /// No DWARF line information is present (`lock:::waits` is refused upfront).
    WithoutLines,
}

impl KernelSymbols {
    /// Builds a [`KernelSymbols`] inventory from raw kernel ELF bytes and its [`Names`].
    pub fn from_elf(elf_bytes: &[u8], machine: Machine, names: &Names) -> Option<Self> {
        let elf = Elf::parse(elf_bytes, machine).ok()?;
        let mut known = BTreeSet::new();
        let mut raw_by_va = BTreeMap::new();
        let mut has_lines = false;

        for (sym, raw_bytes) in elf.symbols() {
            if raw_bytes.is_empty() || raw_bytes.starts_with(b"$") {
                continue;
            }
            let raw = String::from_utf8_lossy(raw_bytes).into_owned();
            if sym.is_function() {
                raw_by_va
                    .entry(sym.at.0)
                    .or_insert_with(|| (sym.len, raw.clone()));
            }
            let va = KernelVa(sym.at.0);
            for named in names.at(Call::At(va)) {
                if named.line.is_some() {
                    has_lines = true;
                }
                known.insert(format_named(&named, Some(&raw)));
            }
        }

        Some(Self {
            known,
            raw_by_va,
            has_lines,
        })
    }

    /// Builds a [`KernelSymbols`] inventory from an explicit set of canonical names (useful in
    /// tests or callers that already enumerated symbols).
    pub fn from_names(known: BTreeSet<String>, lines: LinePresence) -> Self {
        Self {
            known,
            raw_by_va: BTreeMap::new(),
            has_lines: matches!(lines, LinePresence::WithLines),
        }
    }

    /// True if the kernel has at least one known symbol.
    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }

    /// True if the kernel image carries DWARF line information.
    pub fn has_lines(&self) -> bool {
        self.has_lines
    }

    /// True if `name` exists in the kernel's canonical name set.
    pub fn contains(&self, name: &str) -> bool {
        self.known.contains(name)
    }

    /// Looks up the raw ELF symbol covering `va`, if available.
    pub(crate) fn raw_at(&self, va: KernelVa) -> Option<&str> {
        let (from, (len, name)) = self.raw_by_va.range(..=va.0).next_back()?;
        let inside = *len == 0 || va.0.checked_sub(*from)? < *len;
        inside.then_some(name.as_str())
    }

    /// Suggests up to `max` closest canonical names in the kernel for a mistyped or incomplete
    /// name (substring/suffix matches first, then smallest edit distance).
    pub fn suggest(&self, wanted: &str, max: usize) -> Vec<String> {
        let mut scored: Vec<(usize, &String)> = self
            .known
            .iter()
            .map(|cand| {
                let score = if cand.ends_with(&format!(":{wanted}")) || cand.contains(wanted) {
                    0
                } else {
                    edit_distance(wanted, cand).saturating_add(1)
                };
                (score, cand)
            })
            .collect();
        scored.sort_by(|(sa, a), (sb, b)| sa.cmp(sb).then_with(|| a.cmp(b)));
        scored
            .into_iter()
            .take(max)
            .map(|(_, s)| s.clone())
            .collect()
    }
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.len() > 128 || b.len() > 128 {
        return a.len().abs_diff(b.len()).saturating_add(64);
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr: Vec<usize> = vec![0; b.len().saturating_add(1)];
    for (i, &ca) in a.iter().enumerate() {
        if let Some(slot) = curr.first_mut() {
            *slot = i.saturating_add(1);
        }
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let del = prev.get(j.saturating_add(1)).copied().unwrap_or(usize::MAX);
            let ins = curr.get(j).copied().unwrap_or(usize::MAX);
            let sub = prev.get(j).copied().unwrap_or(usize::MAX);
            let best = del
                .saturating_add(1)
                .min(ins.saturating_add(1))
                .min(sub.saturating_add(cost));
            if let Some(slot) = curr.get_mut(j.saturating_add(1)) {
                *slot = best;
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev.last().copied().unwrap_or(0)
}

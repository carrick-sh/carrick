//! Resolving kernel addresses to function names, so two kernels can be compared by name.
use carrick_machine::KernelVa;
use std::fmt;

/// A resolved kernel symbol: function name and byte offset from its start.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Symbol {
    /// Function name (without address or offset).
    pub name: String,
    /// Byte offset from the start of the function.
    pub offset: u64,
}

impl Symbol {
    /// A symbol at the exact start of a function (`offset == 0`).
    pub fn exact(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            offset: 0,
        }
    }

    /// A symbol at a given byte offset within a function.
    pub fn at(name: impl Into<String>, offset: u64) -> Self {
        Self {
            name: name.into(),
            offset,
        }
    }
}

impl fmt::Display for Symbol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.offset == 0 {
            f.write_str(&self.name)
        } else {
            write!(f, "{}+0x{:x}", self.name, self.offset)
        }
    }
}

/// Resolves a kernel virtual address to its function name and offset.
///
/// Until the real symbol reader lands, callers and tests provide an implementation of this trait
/// (for example [`NameTable`]).
pub trait Names {
    /// Returns the function containing `va`, if known.
    fn resolve(&self, va: KernelVa) -> Option<Symbol>;
}

/// A resolver that knows no symbols at all.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoNames;

impl Names for NoNames {
    fn resolve(&self, _va: KernelVa) -> Option<Symbol> {
        None
    }
}

/// A simple in-memory symbol table mapping address ranges `[start, start + size)` to names.
#[derive(Clone, Debug, Default)]
pub struct NameTable {
    entries: Vec<(u64, u64, String)>,
}

impl NameTable {
    /// Creates an empty symbol table.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Inserts a function spanning `[start, start + size)`.
    pub fn insert(&mut self, start: KernelVa, size: u64, name: impl Into<String>) {
        self.entries.push((start.0, size, name.into()));
    }
}

impl Names for NameTable {
    fn resolve(&self, va: KernelVa) -> Option<Symbol> {
        for (start, size, name) in &self.entries {
            if let Some(offset) = va.0.checked_sub(*start)
                && offset < *size
            {
                return Some(Symbol {
                    name: name.clone(),
                    offset,
                });
            }
        }
        None
    }
}

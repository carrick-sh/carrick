//! Where a path leads (#4319): the crate that defines a name, found through
//! every `use` that re-exports it.
//!
//! The source census counts a personality reference by the crate a path
//! starts in. That crate also re-exports neutral types, so before counting,
//! [`Resolver`] follows the path through the workspace's own module tables,
//! read from each crate's library sources, to its definition.
//!
//! An answer is a set, because a name may have a type, a value and a macro
//! of its own, and `cfg` may give it several definitions. A name that
//! cannot be traced (a macro may define it, or it leaves the workspace) is
//! [`Target::Unknown`], which the census counts: missing a definition may
//! count too much and never too little.

use super::{Manifest, contained, module_candidates, path_literals, rust_name, unraw};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// What a path names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Target {
    /// A module of a workspace crate, by package and path.
    Module(String, Vec<String>),
    /// An item (or one of its variants or associated items) that this
    /// package defines.
    Item(String),
    /// The definition was not found.
    Unknown,
}

pub(super) type Targets = BTreeSet<Target>;

/// What one name in a module is bound to.
#[derive(Debug, Clone)]
enum Definition {
    Module,
    Item,
    /// `use`: the path as written, resolved in the binding module.
    Use(Vec<String>),
}

#[derive(Debug, Clone)]
struct Binding {
    definition: Definition,
    public: bool,
}

#[derive(Debug, Default)]
struct Module {
    names: BTreeMap<String, Vec<Binding>>,
    /// Each `use path::*`, and whether it is `pub`.
    globs: Vec<(Vec<String>, bool)>,
    /// Something here may define names this table lacks.
    opaque: bool,
}

/// A module: its package and path.
type ModuleKey = (String, Vec<String>);

/// The module tables read so far. A module's file is read when a path first
/// enters it, so a crate costs only what the paths through it reach.
#[derive(Default)]
struct Tables {
    complete: BTreeMap<ModuleKey, Rc<Module>>,
    /// Inline modules, and those with no file, of the modules read so far.
    inline: BTreeMap<ModuleKey, Module>,
    /// The files that may hold a module, noted when its parent was read.
    files: BTreeMap<ModuleKey, BTreeSet<PathBuf>>,
}

struct Library {
    root: PathBuf,
    /// Every crate name this package's sources may write, and the package it
    /// is; `cfg` tables may give one name to several.
    externs: BTreeMap<String, Targets>,
}

/// Crates with no source here that cannot name the personality. Any other
/// crate from outside the workspace is unknown.
const SYSROOT: [&str; 3] = ["alloc", "core", "std"];

/// One name looked up in one module; `true` sees private names too.
type Lookup = (String, Vec<String>, String, bool);

pub(super) struct Resolver<'a> {
    root: &'a Path,
    libraries: BTreeMap<String, Library>,
    tables: RefCell<Tables>,
}

impl<'a> Resolver<'a> {
    pub(super) fn new(root: &'a Path, manifests: &[Manifest]) -> Self {
        let lib_names: BTreeMap<&str, &str> = manifests
            .iter()
            .filter_map(|manifest| Some((manifest.package.as_str(), manifest.lib_name.as_deref()?)))
            .collect();
        let libraries = manifests
            .iter()
            .map(|manifest| {
                let mut externs: BTreeMap<String, Targets> = BTreeMap::new();
                for (key, real, _) in &manifest.edges {
                    let name = match lib_names.get(real.as_str()) {
                        Some(lib_name) if key == real => (*lib_name).to_owned(),
                        _ => rust_name(key),
                    };
                    let root = Target::Module(real.clone(), Vec::new());
                    externs.entry(name).or_default().insert(root);
                }
                let library = Library {
                    root: manifest.library.clone(),
                    externs,
                };
                (manifest.package.clone(), library)
            })
            .collect();
        Self {
            root,
            libraries,
            tables: RefCell::default(),
        }
    }

    /// Where `path`, written after a name bound to `target`, leads.
    pub(super) fn follow(&self, target: &Target, path: &[String]) -> Targets {
        self.walk(target.clone(), path, None, &mut Vec::new())
    }

    /// Follow `path` from `start`. `from` is the package whose source wrote
    /// it: only that package sees its own private names.
    fn walk(
        &self,
        start: Target,
        path: &[String],
        from: Option<&str>,
        stack: &mut Vec<Lookup>,
    ) -> Targets {
        let Some((name, rest)) = path.split_first() else {
            return Targets::from([start]);
        };
        let Target::Module(package, module) = start else {
            // Past an item, a path names its variant or associated item.
            return Targets::from([start]);
        };
        let private = from == Some(package.as_str());
        let mut found = self.lookup(&package, &module, name, private, stack);
        if found.is_empty() {
            found.insert(Target::Unknown);
        }
        found
            .into_iter()
            .flat_map(|target| self.walk(target, rest, from, stack))
            .collect()
    }

    /// Every definition `name` has in `module`: its own, and those its globs
    /// bring in. A name of the module's own hides a glob's only within one
    /// namespace, so both are kept. Empty when nothing here defines it.
    fn lookup(
        &self,
        package: &str,
        module: &[String],
        name: &str,
        private: bool,
        stack: &mut Vec<Lookup>,
    ) -> Targets {
        let mut found = self.named(package, module, name, private, stack);
        let mut globbed = self.globbed(package, module, name, private, stack);
        if !found.is_empty() {
            // A macro beside a definition cannot define the name again, and
            // the definition hides what an unread glob would bring in.
            globbed.remove(&Target::Unknown);
        }
        found.extend(globbed);
        found
    }

    /// The definitions `module` itself gives `name`.
    fn named(
        &self,
        package: &str,
        module: &[String],
        name: &str,
        private: bool,
        stack: &mut Vec<Lookup>,
    ) -> Targets {
        let table = self.table(package, module);
        let Some(bindings) = table.names.get(name) else {
            return Targets::new();
        };
        let key = (
            package.to_owned(),
            module.to_vec(),
            name.to_owned(),
            private,
        );
        // `use dep;` names itself: the inner lookup is the crate's name.
        if stack.contains(&key) {
            return Targets::new();
        }
        stack.push(key);
        let found = bindings
            .iter()
            .filter(|binding| private || binding.public)
            .flat_map(|binding| match &binding.definition {
                Definition::Module => {
                    let mut path = module.to_vec();
                    path.push(name.to_owned());
                    Targets::from([Target::Module(package.to_owned(), path)])
                }
                Definition::Item => Targets::from([Target::Item(package.to_owned())]),
                Definition::Use(path) => self.resolve(package, module, path, stack),
            })
            .collect();
        stack.pop();
        found
    }

    /// The definitions `module`'s globs give `name`.
    fn globbed(
        &self,
        package: &str,
        module: &[String],
        name: &str,
        private: bool,
        stack: &mut Vec<Lookup>,
    ) -> Targets {
        let table = self.table(package, module);
        let key = (
            package.to_owned(),
            module.to_vec(),
            format!("{name}::*"),
            private,
        );
        if stack.contains(&key) {
            return Targets::new();
        }
        stack.push(key);
        let mut found = Targets::new();
        if table.opaque {
            found.insert(Target::Unknown);
        }
        for (path, public) in &table.globs {
            if !private && !public {
                continue;
            }
            for target in self.resolve(package, module, path, stack) {
                match target {
                    Target::Module(inner, path) => {
                        let private = private && inner == package;
                        found.extend(self.lookup(&inner, &path, name, private, stack));
                    }
                    // An enum's variants, or a glob that leads nowhere known.
                    Target::Item(_) | Target::Unknown => {
                        found.insert(Target::Unknown);
                    }
                }
            }
        }
        stack.pop();
        found
    }

    /// Where a `use` path written in `module` leads.
    fn resolve(
        &self,
        package: &str,
        module: &[String],
        path: &[String],
        stack: &mut Vec<Lookup>,
    ) -> Targets {
        let mut base = module.to_vec();
        let mut rest = path;
        let mut local = false;
        while let Some((first, tail)) = rest.split_first() {
            match first.as_str() {
                "crate" => base.clear(),
                "self" => {}
                "super" => {
                    base.pop();
                }
                _ => break,
            }
            local = true;
            rest = tail;
        }
        let start = Target::Module(package.to_owned(), base);
        let Some((first, tail)) = rest.split_first() else {
            return Targets::from([start]);
        };
        if local {
            return self.walk(start, rest, Some(package), stack);
        }
        // A bare first segment is a name in this module or a crate (`use
        // dep;` is both), else a name one of this module's globs brings in.
        let mut starts = self.named(package, module, first, true, stack);
        if let Some(dependencies) = self.libraries[package].externs.get(first) {
            starts.extend(dependencies.iter().cloned());
        } else if SYSROOT.contains(&first.as_str()) {
            starts.insert(Target::Item(first.clone()));
        }
        if starts.is_empty() {
            return self.walk(start, rest, Some(package), stack);
        }
        starts
            .into_iter()
            .flat_map(|target| self.walk(target, tail, Some(package), stack))
            .collect()
    }

    /// The names `module` holds.
    fn table(&self, package: &str, module: &[String]) -> Rc<Module> {
        let key = (package.to_owned(), module.to_vec());
        if let Some(table) = self.tables.borrow().complete.get(&key) {
            return Rc::clone(table);
        }
        let mut table = Module::default();
        let files = if let Some((_, parent)) = module.split_last() {
            // Reading the parent finds the module's body or its files, both
            // when `cfg` picks between them.
            self.table(package, parent);
            let mut tables = self.tables.borrow_mut();
            table = tables.inline.remove(&key).unwrap_or_default();
            tables.files.remove(&key).unwrap_or_default()
        } else {
            let library = self.libraries.get(package);
            library
                .map(|library| library.root.clone())
                .into_iter()
                .collect()
        };
        for file in &files {
            self.read(file, &key, &mut table);
        }
        let table = Rc::new(table);
        self.tables
            .borrow_mut()
            .complete
            .insert(key, Rc::clone(&table));
        table
    }

    /// Read `file` into the table of the module `key`. A file that cannot be
    /// read as Rust, or that the census refuses to follow, leaves it opaque.
    fn read(&self, file: &Path, key: &ModuleKey, table: &mut Module) {
        let parsed = contained(self.root, file, "module file")
            .ok()
            .and_then(|file| fs::read_to_string(file).ok())
            .and_then(|source| syn::parse_file(&source).ok());
        match parsed {
            Some(parsed) => {
                let mut tables = self.tables.borrow_mut();
                tables.items(file, &[], key, &parsed.items, table);
            }
            None => table.opaque = true,
        }
    }
}

impl Tables {
    /// Add `items`, written in `file` inside its inline modules `inline`, to
    /// `table`, the module `key`.
    fn items(
        &mut self,
        file: &Path,
        inline: &[String],
        key: &ModuleKey,
        items: &[syn::Item],
        table: &mut Module,
    ) {
        for item in items {
            let (ident, visibility) = match item {
                syn::Item::Const(item) => (&item.ident, &item.vis),
                syn::Item::Enum(item) => (&item.ident, &item.vis),
                syn::Item::Fn(item) => (&item.sig.ident, &item.vis),
                syn::Item::Static(item) => (&item.ident, &item.vis),
                syn::Item::Struct(item) => (&item.ident, &item.vis),
                syn::Item::Trait(item) => (&item.ident, &item.vis),
                syn::Item::TraitAlias(item) => (&item.ident, &item.vis),
                syn::Item::Type(item) => (&item.ident, &item.vis),
                syn::Item::Union(item) => (&item.ident, &item.vis),
                syn::Item::Impl(_) => continue,
                syn::Item::Mod(item) => {
                    let name = unraw(&item.ident);
                    table.bind(&name, Definition::Module, &item.vis);
                    let mut child = key.clone();
                    child.1.push(name.clone());
                    if let Some((_, items)) = &item.content {
                        let mut inline = inline.to_vec();
                        inline.push(name);
                        let mut inner = self.inline.remove(&child).unwrap_or_default();
                        self.items(file, &inline, &child, items, &mut inner);
                        self.inline.insert(child, inner);
                        continue;
                    }
                    let mut paths = Vec::new();
                    for attribute in &item.attrs {
                        let tokens = quote::ToTokens::to_token_stream(&attribute.meta);
                        path_literals(&tokens.into_iter().collect::<Vec<_>>(), &mut paths);
                    }
                    // Any of these may be the module's file; each adds to
                    // what its names may mean.
                    let mut files = module_candidates(file, inline, &name, &paths);
                    files.retain(|candidate| candidate.is_file());
                    if files.is_empty() {
                        self.inline.entry(child.clone()).or_default().opaque = true;
                    }
                    self.files.entry(child).or_default().extend(files);
                    continue;
                }
                syn::Item::ExternCrate(item) => {
                    let krate = unraw(&item.ident);
                    let name = item
                        .rename
                        .as_ref()
                        .map_or_else(|| krate.clone(), |(_, name)| unraw(name));
                    let path = if krate == "self" {
                        vec!["crate".to_owned()]
                    } else {
                        vec![krate]
                    };
                    table.bind(&name, Definition::Use(path), &item.vis);
                    continue;
                }
                syn::Item::Use(item) => {
                    table.import(&item.tree, &[], &item.vis);
                    continue;
                }
                // `macro_rules!` names are not path names; an exported one
                // is not found, so it is unknown. Any other macro, and a
                // foreign block, may define names.
                syn::Item::Macro(item) if item.ident.is_some() => continue,
                _ => {
                    table.opaque = true;
                    continue;
                }
            };
            table.bind(&unraw(ident), Definition::Item, visibility);
        }
    }
}

impl Module {
    fn bind(&mut self, name: &str, definition: Definition, visibility: &syn::Visibility) {
        self.names
            .entry(name.to_owned())
            .or_default()
            .push(Binding {
                definition,
                public: matches!(visibility, syn::Visibility::Public(_)),
            });
    }

    fn import(&mut self, tree: &syn::UseTree, prefix: &[String], visibility: &syn::Visibility) {
        let joined = |segment: &proc_macro2::Ident| {
            let mut path = prefix.to_vec();
            let segment = unraw(segment);
            // `a::{self}` names `a`.
            if segment != "self" || path.is_empty() {
                path.push(segment);
            }
            path
        };
        match tree {
            syn::UseTree::Path(tree) => {
                self.import(&tree.tree, &joined(&tree.ident), visibility);
            }
            syn::UseTree::Group(tree) => {
                for tree in &tree.items {
                    self.import(tree, prefix, visibility);
                }
            }
            syn::UseTree::Name(tree) => {
                let path = joined(&tree.ident);
                if let Some(name) = path.last().cloned() {
                    self.bind(&name, Definition::Use(path), visibility);
                }
            }
            syn::UseTree::Rename(tree) => {
                if tree.rename != "_" {
                    let path = joined(&tree.ident);
                    self.bind(&unraw(&tree.rename), Definition::Use(path), visibility);
                }
            }
            syn::UseTree::Glob(_) => self.globs.push((
                prefix.to_vec(),
                matches!(visibility, syn::Visibility::Public(_)),
            )),
        }
    }
}

//! Where the kernel stops itself, and why no program gets there: what `carrick_wire::reason` promises.
//!
//! It reads the sources of all guest crates. For each law it asks whether somebody relies on it, and whether the planted mistake or the
//! test that shows it is there, and says the same. In a crate that says `gives_reasons = true` in its `Cargo.toml` it refuses every stop
//! that gives no reason.
//!
//! **Then it looks into a built kernel.** Rust keeps the file, the line and the column of each stop there. If one of them isn't in the
//! list, the reader of the sources has missed something, or the compiler has put a stop where nobody wrote one. A sum that may run over is
//! such a stop too, and so is a division by 0. Those are only listed for now.
//!
//! **What it doesn't see,** so the reviewer has to:
//! - whether a reason is true,
//! - whatever stops inside Rust's own library, if Rust keeps the library's place and not ours,
//! - a function of the library that stops, if a sum begins with its call, as in `Duration::from_nanos_u128(x) + y`. Rust gives both one
//!   place, so it passes for the sum,
//! - one that is handed on by its name, as in `.map(Option::unwrap)`: Rust keeps a place in the library,
//! - an index in a macro's own text, if only a crate without the promise uses that macro: Rust keeps the place where it's used,
//! - the same with a sum that begins with the macro, as in `at!(table, i) + 1`. It passes for the sum,
//! - an index in code that this kernel doesn't have,
//! - what `unsafe` code promises the compiler. If that isn't true, nothing stops. Only `unreachable_unchecked` is refused.
#![expect(
    clippy::wildcard_enum_match_arm,
    reason = "Rust's grammar has many more cases than this looks for"
)]
use crate::sources::{Test, entries};
use carrick_elf::{Address, Elf, Machine, SegmentKind};
use carrick_wire::{Cursor, index, record, wrong};
use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs, io, mem,
    path::{Path, PathBuf},
};
use syn::{
    Attribute, Block, Expr, ExprLit, Item, Lit, Macro, Meta, Token,
    parse::Parser,
    punctuated::Punctuated,
    spanned::Spanned,
    visit::{self, Visit},
};

/// The functions that stop, by either form of their names.
const STOPS: [&str; 3] = ["stop", "check", "must"];
/// They stop too, and give no reason.
const OTHER_WAYS: [&str; 10] = [
    "panic",
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "todo",
    "unimplemented",
    "unreachable",
];
/// So do these methods.
const METHODS: [&str; 4] = ["unwrap", "expect", "unwrap_err", "expect_err"];
/// What the compiler takes for a place where nobody ever comes. If somebody does, the kernel doesn't even stop.
const UNCHECKED: &str = "unreachable_unchecked";
/// Where the functions themselves are.
const HOW_TO_STOP: [&str; 2] = [
    "crates/carrick-wire/src/reason.rs",
    "crates/carrick-wire/src/stop.rs",
];

/// A place in the sources, as Rust writes it: the first line and the first column are 1.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct At {
    pub file: String,
    pub line: u32,
    pub column: u32,
}
impl fmt::Display for At {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.file, self.line, self.column)
    }
}
#[derive(Debug)]
enum Why {
    /// The lines above hold it.
    Because { says: String, why: String },
    /// The law with this name.
    Law(String),
}
#[derive(Debug)]
struct Law {
    name: String,
    at: At,
    says: String,
    why: String,
    shown_by: String,
}
/// A planted mistake, and what its tests hear.
#[derive(Clone, Debug)]
pub struct Mistake {
    /// `crate_name::Name`
    pub name: String,
    pub says: Vec<String>,
}

/// All that was read.
#[derive(Debug, Default)]
pub struct Found {
    places: BTreeMap<At, Why>,
    laws: Vec<Law>,
    /// Sums that may run over, and divisions. The compiler knows which of them can't stop.
    sums: BTreeSet<At>,
    /// Where an index begins. If a sum begins with it, Rust gives both one place, and nobody can tell which of them stops.
    indexes: BTreeSet<At>,
    /// `crates/carrick-wire/`, for each crate that gives its reasons.
    done: Vec<String>,
    /// What is wrong already.
    wrong: Vec<String>,
}
impl Found {
    /// Reads one file, and returns its modules that have files of their own.
    ///
    /// # Errors
    /// If it isn't Rust.
    pub fn read(&mut self, path: &str, text: &str) -> Result<Vec<Module>, String> {
        let file = syn::parse_file(text).map_err(|why| format!("{path}: {why}"))?;
        let is_done = self.done.iter().any(|its| path.starts_with(its.as_str()));
        let mut reader = Reader {
            found: self,
            path,
            is_done,
            in_const: false,
            in_const_fn: false,
            modules: Vec::new(),
        };
        if !HOW_TO_STOP.contains(&path) && is_there(&file.attrs) {
            reader.visit_file(&file)
        }
        Ok(reader.modules)
    }
    /// The crate in this folder does.
    pub fn gives_reasons(&mut self, folder: &str) {
        self.done.push(format!("{folder}/"))
    }
    /// All guest crates, below the root of the repository.
    ///
    /// # Errors
    /// If a file can't be read, or a module's isn't there.
    pub fn of_guests(root: &Path) -> Result<Found, String> {
        let mut found = Found::default();
        for package in entries(&root.join("crates")).map_err(|why| why.to_string())? {
            let says = package.join("Cargo.toml");
            let says = fs::read_to_string(&says).map_err(|why| format!("{says:?}: {why}"))?;
            let is_done = promises(&says).map_err(|why| format!("{}: {why}", package.display()))?;
            if !is_guest(&says) {
                continue;
            }
            let name = |path: &Path| {
                let below = path.strip_prefix(root).unwrap_or(path);
                below.display().to_string()
            };
            if is_done {
                found.gives_reasons(&name(&package))
            }
            let tops = ["src/lib.rs", "src/main.rs"].map(|top| package.join(top));
            let mut left: Vec<_> = tops.into_iter().filter(|top| top.is_file()).collect();
            while let Some(path) = left.pop() {
                let text = fs::read_to_string(&path).map_err(|why| format!("{path:?}: {why}"))?;
                for module in found.read(&name(&path), &text)? {
                    left.push(module.file(&path)?)
                }
            }
        }
        // In a crate that isn't done, a bare text may have a name too.
        let laws: BTreeSet<_> = found.laws.iter().map(|law| law.name.clone()).collect();
        let mut places = mem::take(&mut found.places);
        places.retain(|at, why| match why {
            Why::Law(name) => laws.contains(name) || found.is_done(at),
            Why::Because { .. } => true,
        });
        found.places = places;
        Ok(found)
    }
    /// Each place that gives a reason, with it.
    pub fn list(&self) -> String {
        let mut list = String::new();
        for (at, why) in &self.places {
            let line = match why {
                Why::Because { says, why } => format!("{at}: {says}\n    {why}\n"),
                Why::Law(name) => {
                    let Some(law) = self.laws.iter().find(|law| law.name == *name) else {
                        continue;
                    };
                    let Law {
                        says,
                        why,
                        shown_by,
                        ..
                    } = law;
                    format!("{at}: {says}\n    {name}: {why}. {shown_by} shows it\n")
                }
            };
            list += &line
        }
        list
    }
    /// What breaks a rule, without looking at a kernel.
    pub fn wrong(&self, mistakes: &[Mistake], tests: &[Test]) -> Vec<String> {
        let mut wrong = self.wrong.clone();
        let mut names = BTreeSet::new();
        for law in &self.laws {
            let Law { name, at, .. } = law;
            if !names.insert(name) {
                wrong.push(format!("{at}: another law is called {name} too"))
            }
            let relies = |why: &Why| matches!(why, Why::Law(its) if its == name);
            if !self.places.values().any(relies) && !wrong!(ALawNeedsNoPlace) {
                wrong.push(format!("{at}: nobody relies on {name} any more"))
            }
            wrong.extend(law.is_shown(mistakes, tests))
        }
        for (at, why) in &self.places {
            if let Why::Law(name) = why
                && !names.contains(name)
            {
                wrong.push(format!("{at}: {name} is no law"))
            }
        }
        wrong
    }
    /// Those stops of a built kernel that nobody gives a reason for, in the crates that give theirs.
    pub fn unknown(&self, stops: &BTreeSet<At>) -> Vec<String> {
        let ours = stops.iter().filter(|at| self.is_done(at));
        let unknown = ours.filter(|at| !self.places.contains_key(at) && !self.is_sum(at));
        unknown
            .filter(|_| !wrong!(NobodyLooksIntoTheKernel))
            .map(|at| format!("{at}: the kernel can stop here, and nobody says why it doesn't"))
            .collect()
    }
    /// Is it in a crate that gives its reasons?
    fn is_done(&self, at: &At) -> bool {
        self.done.iter().any(|its| at.file.starts_with(its))
    }
    /// Can only a sum or a division stop there?
    fn is_sum(&self, at: &At) -> bool {
        self.sums.contains(at) && (!self.indexes.contains(at) || wrong!(AnIndexPassesForASum))
    }
    /// How many of these stops give a reason, in the crates that give theirs, and all those that are sums or divisions.
    pub fn known<'a>(&self, stops: &'a BTreeSet<At>) -> (usize, Vec<&'a At>) {
        let ours = stops.iter().filter(|at| self.is_done(at));
        let (listed, others): (Vec<_>, Vec<_>) = ours.partition(|at| self.places.contains_key(at));
        let sums = others.into_iter().filter(|at| self.is_sum(at));
        (listed.len(), sums.collect())
    }
    /// Takes the reason at the first of these stops away, as if the reader had missed it.
    pub fn forget_one(&mut self, stops: &BTreeSet<At>) -> Option<At> {
        let mut ours = stops.iter().filter(|at| self.is_done(at));
        let one = ours.find(|at| self.places.contains_key(at))?;
        self.places.remove(one);
        Some(one.clone())
    }
}
/// Is it linted as code that runs in a guest?
fn is_guest(manifest: &str) -> bool {
    let linted = manifest.lines().find(|line| line.starts_with("linted = "));
    let runs_in_a_guest = ["\"guest\"", "\"kernel\"", "\"leaf\"", "\"personality\""];
    linted.is_some_and(|it| runs_in_a_guest.iter().any(|word| it.contains(word)))
}
/// Does the crate with this `Cargo.toml` promise a reason for each stop?
///
/// # Errors
/// If it says so in another way than all others, or if nobody would look at it.
pub fn promises(manifest: &str) -> Result<bool, String> {
    let is_comment = |line: &&str| line.trim_start().starts_with('#');
    let mut lines = manifest.lines().filter(|line| !is_comment(line));
    let Some(line) = lines.find(|line| line.contains("gives_reasons")) else {
        return Ok(false);
    };
    if line != "gives_reasons = true" {
        return match wrong!(AnOddPromiseIsNone) {
            true => Ok(false),
            false => Err(format!("write `gives_reasons = true`, and not `{line}`")),
        };
    }
    if !is_guest(manifest) {
        return Err("it gives its reasons, and isn't linted as guest code, so nobody looks".into());
    }
    Ok(true)
}
impl Law {
    /// Is what shows it there, and does it say the same?
    fn is_shown(&self, mistakes: &[Mistake], tests: &[Test]) -> Option<String> {
        let Law {
            name,
            at,
            says,
            shown_by,
            ..
        } = self;
        if let Some(mistake) = mistakes.iter().find(|it| it.name == *shown_by) {
            let same = mistake.says.iter().any(|its| says.contains(its));
            return (!same && !wrong!(AMistakeMaySayAnything)).then(|| {
                let its = mistake.says.join("\", \"");
                format!("{at}: {name} says \"{says}\", and with {shown_by} a test hears \"{its}\"")
            });
        }
        let is_there = tests
            .iter()
            .any(|test| test.name == *shown_by && test.runs_somewhere());
        (!is_there && !wrong!(NobodyShowsALaw))
            .then(|| format!("{at}: {name} is shown by {shown_by}, which isn't there"))
    }
}

/// A module in a file of its own.
#[derive(Debug)]
pub struct Module {
    name: String,
    /// `#[path = ".."]`
    path: Option<String>,
}
impl Module {
    /// Its file, if `parent` names it.
    fn file(&self, parent: &Path) -> Result<PathBuf, String> {
        let beside = parent.parent().unwrap_or(parent);
        if let Some(path) = &self.path {
            return Ok(beside.join(path));
        }
        let is_top = ["lib.rs", "main.rs", "mod.rs"]
            .iter()
            .any(|top| parent.ends_with(top));
        let folder = if is_top {
            beside.to_owned()
        } else {
            parent.with_extension("")
        };
        let files = [
            folder.join(&self.name).with_extension("rs"),
            folder.join(&self.name).join("mod.rs"),
        ];
        let mut files = files.into_iter().filter(|file| file.is_file());
        files
            .next()
            .ok_or_else(|| format!("{} has no file for {}", parent.display(), self.name))
    }
}

/// Is what has these attributes in any kernel? Tests and planted code aren't, and may stop as they like.
fn is_there(attributes: &[Attribute]) -> bool {
    attributes.iter().all(|it| {
        let condition = it.path().is_ident("cfg").then(|| it.parse_args::<Meta>());
        !matches!(condition, Some(Ok(it)) if holds(&it) == Some(false))
    })
}
/// `None` if that depends on the kernel.
fn holds(condition: &Meta) -> Option<bool> {
    const NEVER: [&str; 5] = ["test", "carrick_planted", "doctest", "loom", "miri"];
    let Meta::List(list) = condition else {
        let never = NEVER
            .iter()
            .any(|name| matches!(condition, Meta::Path(it) if it.is_ident(name)));
        return never.then_some(false);
    };
    let parts = Punctuated::<Meta, Token![,]>::parse_terminated.parse2(list.tokens.clone());
    let parts: Vec<_> = parts.ok()?.iter().map(holds).collect();
    // One that says this decides, and otherwise all have to say the other.
    let decides = |one: bool| match parts.contains(&Some(one)) {
        true => Some(one),
        false => parts.iter().all(|it| *it == Some(!one)).then_some(!one),
    };
    if list.path.is_ident("all") {
        decides(false)
    } else if list.path.is_ident("any") {
        decides(true)
    } else if list.path.is_ident("not") {
        parts.first().copied().flatten().map(|it| !it)
    } else {
        None
    }
}

struct Reader<'a> {
    found: &'a mut Found,
    path: &'a str,
    is_done: bool,
    /// The compiler works it out, and it isn't in the kernel.
    in_const: bool,
    /// It may be, and may not.
    in_const_fn: bool,
    modules: Vec<Module>,
}
impl Reader<'_> {
    fn at(&self, span: Span) -> At {
        let start = span.start();
        At {
            file: self.path.to_owned(),
            line: start.line.try_into().unwrap_or(u32::MAX),
            column: (start.column + 1).try_into().unwrap_or(u32::MAX),
        }
    }
    fn refuse(&mut self, span: Span, why: &str) {
        let at = self.at(span);
        self.found.wrong.push(format!("{at}: {why}"))
    }
    /// The texts of `because` or `law`. Each has to be there, and to say something of its own.
    fn texts<const N: usize>(&mut self, call: &syn::ExprCall) -> Option<[String; N]> {
        let texts = call.args.iter().map(|arg| match arg {
            Expr::Lit(ExprLit {
                lit: Lit::Str(text),
                ..
            }) => Some(text.value()),
            _ => None,
        });
        let texts = texts.collect::<Option<Vec<_>>>();
        let Some(texts) = texts.and_then(|all| <[String; N]>::try_from(all).ok()) else {
            self.refuse(call.span(), "a reason is made of texts that stand there");
            return None;
        };
        // One that only says the same again is none either.
        let different: BTreeSet<_> = texts.iter().map(|text| text.trim()).collect();
        let says_nothing = different.contains("") || different.len() < N;
        if says_nothing && !wrong!(AnEmptyReasonWillDo) {
            self.refuse(call.span(), "this reason says nothing")
        }
        Some(texts)
    }
    /// A call of one that stops.
    fn stops(&mut self, call: &syn::ExprCall) {
        let why = match call.args.last() {
            Some(Expr::Call(why)) if is_called(why, "because") => match self.texts(why) {
                Some([says, why]) => Some(Why::Because { says, why }),
                // That has been refused already.
                None => return,
            },
            Some(Expr::Path(law)) => {
                let name = law.path.segments.last().map(|it| it.ident.to_string());
                let is_const = |name: &String| !name.contains(|c: char| c.is_ascii_lowercase());
                name.filter(is_const).map(Why::Law)
            }
            _ => None,
        };
        if let Some(why) = why {
            let at = self.at(call.span());
            self.found.places.insert(at, why);
        } else if self.is_done && !wrong!(AStopNeedsNoReason) {
            self.refuse(call.span(), "this stop gives no reason")
        }
    }
    /// What the compiler works out.
    fn constant(&mut self, f: impl FnOnce(&mut Self)) {
        let before = mem::replace(&mut self.in_const, true);
        f(self);
        self.in_const = before
    }
    fn function(&mut self, signature: &syn::Signature, f: impl FnOnce(&mut Self)) {
        let is_const = signature.constness.is_some();
        let before = mem::replace(&mut self.in_const_fn, is_const);
        f(self);
        self.in_const_fn = before
    }
    /// `const NAME: Reason = law(..)`. False if it's another one.
    fn law(&mut self, name: &syn::Ident, value: &Expr) -> bool {
        let Expr::Call(call) = value else {
            return false;
        };
        if !is_called(call, "law") {
            return false;
        }
        if let Some([says, why, shown_by]) = self.texts(call) {
            self.found.laws.push(Law {
                name: name.to_string(),
                at: self.at(name.span()),
                says,
                why,
                shown_by,
            })
        }
        true
    }
    /// Those that stop, in text that is no expression, such as a macro's own.
    fn tokens(&mut self, tokens: TokenStream) {
        const HIDES: &str = "a macro has a stop in it, and hides where it is";
        // The last name, and the sign before it.
        let mut before = (None, String::new());
        for token in tokens {
            match token {
                TokenTree::Group(group) => {
                    let (sign, name) = mem::take(&mut before);
                    let name = name.as_str();
                    // `expect` is an attribute too.
                    let is_method = matches!(sign, Some('.' | ':')) && METHODS.contains(&name);
                    let stops = STOPS.contains(&name) || name == UNCHECKED || is_method;
                    if stops && group.delimiter() == Delimiter::Parenthesis {
                        self.refuse(group.span(), HIDES)
                    }
                    self.tokens(group.stream())
                }
                TokenTree::Punct(sign) => {
                    let (_, name) = mem::take(&mut before);
                    if sign.as_char() == '!' && OTHER_WAYS.contains(&name.as_str()) {
                        self.refuse(sign.span(), HIDES)
                    }
                    before.0 = Some(sign.as_char())
                }
                TokenTree::Ident(name) => {
                    if name == "track_caller" {
                        self.keeps_the_callers_place(name.span())
                    }
                    before.1 = name.to_string();
                }
                _ => before = (None, String::new()),
            }
        }
    }
    /// Then a stop in it has the place of whoever calls it. If that is in a crate without the promise, nobody asks for its reason.
    fn keeps_the_callers_place(&mut self, span: Span) {
        if self.is_done && !wrong!(TheCallersPlaceWillDo) {
            self.refuse(span, "`track_caller` hides where this stops")
        }
    }
}
/// May the kernel stop there, because the result has no room or something is divided by 0?
fn runs_over(sign: &syn::BinOp) -> bool {
    use syn::BinOp::*;
    matches!(
        sign,
        Add(_)
            | Sub(_)
            | Mul(_)
            | Div(_)
            | Rem(_)
            | Shl(_)
            | Shr(_)
            | AddAssign(_)
            | SubAssign(_)
            | MulAssign(_)
            | DivAssign(_)
            | RemAssign(_)
            | ShlAssign(_)
            | ShrAssign(_)
    )
}
fn name(call: &syn::ExprCall) -> Option<String> {
    let Expr::Path(function) = &*call.func else {
        return None;
    };
    Some(function.path.segments.last()?.ident.to_string())
}
fn is_called(call: &syn::ExprCall, its: &str) -> bool {
    name(call).is_some_and(|name| name == its)
}
impl<'ast> Visit<'ast> for Reader<'_> {
    fn visit_attribute(&mut self, attribute: &'ast Attribute) {
        if attribute.path().is_ident("track_caller") {
            self.keeps_the_callers_place(attribute.path().span())
        } else if attribute.path().is_ident("cfg_attr")
            && let Meta::List(list) = &attribute.meta
        {
            self.tokens(list.tokens.clone())
        }
    }
    fn visit_item(&mut self, item: &'ast Item) {
        let attributes = match item {
            Item::Const(it) => &it.attrs,
            Item::Fn(it) => &it.attrs,
            Item::Impl(it) => &it.attrs,
            Item::Macro(it) => &it.attrs,
            Item::Mod(it) => &it.attrs,
            Item::Static(it) => &it.attrs,
            Item::Trait(it) => &it.attrs,
            _ => &vec![],
        };
        if is_there(attributes) {
            visit::visit_item(self, item)
        }
    }
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if module.content.is_some() {
            return visit::visit_item_mod(self, module);
        }
        let path = module.attrs.iter().find_map(|it| match &it.meta {
            Meta::NameValue(it) if it.path.is_ident("path") => match &it.value {
                Expr::Lit(ExprLit {
                    lit: Lit::Str(path),
                    ..
                }) => Some(path.value()),
                _ => None,
            },
            _ => None,
        });
        let name = module.ident.to_string();
        self.modules.push(Module { name, path })
    }
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        self.function(&function.sig, |it| visit::visit_item_fn(it, function))
    }
    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if is_there(&function.attrs) {
            self.function(&function.sig, |it| visit::visit_impl_item_fn(it, function))
        }
    }
    fn visit_trait_item_fn(&mut self, function: &'ast syn::TraitItemFn) {
        if is_there(&function.attrs) {
            self.function(&function.sig, |it| visit::visit_trait_item_fn(it, function))
        }
    }
    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        if !self.law(&item.ident, &item.expr) {
            self.constant(|it| visit::visit_item_const(it, item))
        }
    }
    fn visit_impl_item_const(&mut self, item: &'ast syn::ImplItemConst) {
        if is_there(&item.attrs) && !self.law(&item.ident, &item.expr) {
            self.constant(|it| visit::visit_impl_item_const(it, item))
        }
    }
    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.constant(|it| visit::visit_item_static(it, item))
    }
    fn visit_expr_const(&mut self, block: &'ast syn::ExprConst) {
        self.constant(|it| visit::visit_expr_const(it, block))
    }
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if is_there(&local.attrs) {
            visit::visit_local(self, local)
        }
    }
    fn visit_expr_block(&mut self, block: &'ast syn::ExprBlock) {
        if is_there(&block.attrs) {
            visit::visit_expr_block(self, block)
        }
    }
    fn visit_expr_if(&mut self, it: &'ast syn::ExprIf) {
        if is_there(&it.attrs) {
            visit::visit_expr_if(self, it)
        }
    }
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        let name = name(call).unwrap_or_default();
        if STOPS.contains(&name.as_str()) {
            self.stops(call);
            // Its reason has been read.
            let others = call.args.len().saturating_sub(1);
            return call
                .args
                .iter()
                .take(others)
                .for_each(|it| self.visit_expr(it));
        }
        let stops = name == UNCHECKED || METHODS.contains(&name.as_str());
        if self.is_done && !self.in_const && stops {
            self.refuse(call.func.span(), "this stops, and gives no reason")
        }
        // Any other crate may have a function of its own with this name.
        let is_ours = self.is_done || wrong!(AnyBecauseIsAReason);
        match name.as_str() {
            "because" if is_ours => self.refuse(
                call.span(),
                "the lines above hold it only at the place itself, so this belongs into the call",
            ),
            "law" if is_ours => self.refuse(call.span(), "a law is a `const` with a name"),
            "builds_if" | "laid_out" if self.is_done && !self.in_const && !self.in_const_fn => {
                self.refuse(call.span(), "only a `const` may ask the compiler")
            }
            _ => {}
        }
        visit::visit_expr_call(self, call)
    }
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if self.is_done && !self.in_const && METHODS.iter().any(|it| call.method == it) {
            self.refuse(call.method.span(), "this stops, and gives no reason")
        }
        visit::visit_expr_method_call(self, call)
    }
    fn visit_expr_binary(&mut self, sum: &'ast syn::ExprBinary) {
        if runs_over(&sum.op) {
            self.found.sums.insert(self.at(sum.span()));
        }
        visit::visit_expr_binary(self, sum)
    }
    fn visit_expr_index(&mut self, index: &'ast syn::ExprIndex) {
        self.found.indexes.insert(self.at(index.span()));
        visit::visit_expr_index(self, index)
    }
    /// Rust gives what is in it the place of the outermost parenthesis.
    fn visit_expr_paren(&mut self, it: &'ast syn::ExprParen) {
        let mut inner = &*it.expr;
        while let Expr::Paren(next) = inner {
            inner = &next.expr
        }
        let at = self.at(it.span());
        let is_sum = match inner {
            Expr::Binary(sum) => runs_over(&sum.op),
            Expr::Unary(it) => matches!(it.op, syn::UnOp::Neg(_)),
            _ => false,
        };
        if is_sum && !wrong!(AParenthesisHidesASum) {
            self.found.sums.insert(at);
        } else if matches!(inner, Expr::Index(_)) {
            self.found.indexes.insert(at);
        }
        visit::visit_expr_paren(self, it)
    }
    fn visit_expr_unary(&mut self, it: &'ast syn::ExprUnary) {
        if matches!(it.op, syn::UnOp::Neg(_)) {
            self.found.sums.insert(self.at(it.span()));
        }
        visit::visit_expr_unary(self, it)
    }
    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if item.ident.is_some() {
            // What it makes is only known where somebody uses it.
            if self.is_done {
                self.tokens(item.mac.tokens.clone())
            }
            return;
        }
        self.visit_macro(&item.mac)
    }
    fn visit_macro(&mut self, it: &'ast Macro) {
        let name = it.path.segments.last().map(|it| it.ident.to_string());
        let is_other_way = OTHER_WAYS.contains(&name.unwrap_or_default().as_str());
        if self.is_done && !self.in_const && is_other_way && !wrong!(OtherWaysToStopPass) {
            self.refuse(it.path.span(), "this stops, and gives no reason")
        }
        let exprs = Punctuated::<Expr, Token![,]>::parse_terminated;
        if let Ok(all) = it.parse_body_with(exprs) {
            for one in &all {
                self.visit_expr(one)
            }
        } else if let Ok(file) = it.parse_body::<syn::File>() {
            for one in &file.items {
                self.visit_item(one)
            }
        } else if let Ok(all) = it.parse_body_with(Block::parse_within) {
            for one in &all {
                self.visit_stmt(one)
            }
        } else if self.is_done {
            self.tokens(it.tokens.clone())
        }
    }
}

/// The planted mistakes that all crates list, as their sources have them.
///
/// # Errors
/// If a file can't be read.
pub fn mistakes(root: &Path) -> io::Result<Vec<Mistake>> {
    let mut all = Vec::new();
    for package in entries(&root.join("crates"))? {
        let name = package.file_name().and_then(|name| name.to_str());
        let name = name.unwrap_or_default().replace('-', "_");
        let mut files = entries(&package.join("src/mistakes"))?;
        files.push(package.join("src/mistakes.rs"));
        for file in files.iter().filter(|file| file.is_file()) {
            let tokens = fs::read_to_string(file)?.parse::<TokenStream>();
            let tokens = tokens.map_err(|why| io::Error::other(format!("{file:?}: {why}")))?;
            listed(&name, tokens, &mut all)
        }
    }
    Ok(all)
}
/// `Name => ["a test" says "its words", ..]`, wherever one is.
fn listed(krate: &str, tokens: TokenStream, all: &mut Vec<Mistake>) {
    let tokens: Vec<_> = tokens.into_iter().collect();
    for token in &tokens {
        if let TokenTree::Group(group) = token {
            listed(krate, group.stream(), all)
        }
    }
    for four in tokens.windows(4) {
        if let [
            TokenTree::Ident(name),
            TokenTree::Punct(first),
            TokenTree::Punct(second),
            TokenTree::Group(tests),
        ] = four
            && (first.as_char(), second.as_char()) == ('=', '>')
        {
            let tests: Vec<_> = tests.stream().into_iter().collect();
            let says = tests.windows(2).filter_map(|two| match two {
                [TokenTree::Ident(says), TokenTree::Literal(words)] if says == "says" => {
                    syn::parse_str::<syn::LitStr>(&words.to_string()).ok()
                }
                _ => None,
            });
            all.push(Mistake {
                name: format!("{krate}::{name}"),
                says: says.map(|words| words.value()).collect(),
            })
        }
    }
}

record! {
    /// What Rust keeps of each stop: `core::panic::Location`.
    struct Location {
        file: Address,
        file_len: u64,
        line: u32,
        column: u32,
    }
}
/// Where this kernel can stop, as far as Rust wrote it down. A few of them may be only near a number that looks like one.
///
/// # Errors
/// If it's no kernel for this CPU.
pub fn stops_in(kernel: &[u8], machine: Machine) -> Result<BTreeSet<At>, String> {
    let elf = Elf::parse(kernel, machine).map_err(|why| format!("no kernel: {why:?}"))?;
    let segments = elf.segments().filter(|it| it.kind == SegmentKind::LOAD);
    let segments: Option<Vec<_>> = segments
        .map(|it| Some((it.address.0, elf.contents(&it)?)))
        .collect();
    let segments = segments.ok_or("its segments aren't all there")?;
    let file = |at: &Location| {
        let (start, bytes) = segments
            .iter()
            .find(|(start, bytes)| (*start..start + bytes.len() as u64).contains(&at.file.0))?;
        let rest = bytes.get(index(at.file.0 - start)..)?;
        let name = std::str::from_utf8(rest.get(..index(at.file_len))?).ok()?;
        name.ends_with(".rs").then(|| name.to_owned())
    };
    let mut stops = BTreeSet::new();
    for (_, bytes) in &segments {
        // Its pointer is aligned, and so is a segment's page.
        for at in (0..bytes.len()).step_by(size_of::<u64>()) {
            let it = Cursor::starting(bytes, at).and_then(|mut left| left.take::<Location>());
            if let Some(it) = it
                && let Some(file) = file(&it)
            {
                let Location { line, column, .. } = it;
                stops.insert(At { file, line, column });
            }
        }
    }
    Ok(stops)
}

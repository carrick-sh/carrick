//! Nobody passes a bare number, or bytes that could be anything, in the kernel, the memory and the Linux crates
//! (NUMBER and BYTES, DESIGN.md 3.1): neither in a signature nor in a field.
//!
//! What rustdoc knows is what the compiler knows: private items, what a macro has made, and what an alias stands for. Of
//! another crate's alias, such as `c_int` or `NonZeroU32`, it knows only that it is one. So each of those is found too,
//! unless [`ALIASES`] has it.
//!
//! It leaves alone:
//! - the one field of a struct, because that is where a type is defined,
//! - a field whose name begins with `_`, which nobody reads,
//! - an atomic, which has rules of its own in `clippy.toml`,
//! - what a trait dictates to its implementations. The trait itself is looked at, and so is what an implementation
//!   chooses: `impl From<Fd> for u32` and `type Out = u64`.
//!
//! Any other exception stands at its place, as a line of documentation that says what the number is: `/// Bare: a count of
//! pages.` On a type it names the fields that it's for: ``/// Bare: `len` and `room` are counts.`` So a field that comes
//! later needs a word of its own. One that excuses nothing is wrong too, and none stays longer than it's needed.
//!
//! **What it doesn't see,** so the reviewer has to:
//! - a type's one field, whatever it is: `struct S(Vec<(u64, usize)>)`,
//! - constants, statics, the bounds of a type, and `type F = fn(u64)` where nobody uses it,
//! - a function inside another one, and what is only there for the guest or for the other CPU,
//! - a public field whose name begins with `_`,
//! - a number that comes to a function later, if the function has a line already. On a type a line names its fields, so
//!   there it's seen.
//!
//! `/// Bare until #1: a set of CPUs.` is for what ought to have a type, and the issue that will give it one. There may
//! only ever be fewer of those: [`UNTIL`].
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// How many bare numbers wait for a type. Whoever gives one a type counts down here. Nobody counts up.
const UNTIL: usize = 32;
const LINTED: [&str; 4] = [
    "carrick-guest-linux",
    "carrick-kernel",
    "carrick-linux-abi",
    "carrick-mem",
];
/// rustdoc's JSON isn't stable. If a new compiler has another one, look here whether the lint still understands it. The
/// examples say so.
const FORMAT: u64 = 57;

fn root() -> PathBuf {
    // Read now, not at build time: a shared target directory may hold another checkout's test.
    let here = std::env::var("CARGO_MANIFEST_DIR").expect("run it with `cargo test`");
    Path::new(&here).join("../..").canonicalize().unwrap()
}
/// What rustdoc knows of a library.
fn read(workspace: &Path, package: &str) -> Value {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("bare-target");
    let done = Command::new(env!("CARGO"))
        .current_dir(workspace)
        .env("RUSTC_BOOTSTRAP", "1")
        .env_remove("RUSTFLAGS")
        .env("CARGO_TARGET_DIR", &target)
        .args(["rustdoc", "--offline", "--quiet", "--lib", "-p", package])
        .args(["--", "-Zunstable-options", "--output-format", "json"])
        .args(["--document-private-items", "--document-hidden-items"])
        .args(["--cap-lints", "allow"])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&done.stderr);
    assert!(done.status.success(), "{package}: {said}");
    let file = format!("doc/{}.json", package.replace('-', "_"));
    let all: Value = serde_json::from_slice(&fs::read(target.join(file)).unwrap()).unwrap();
    assert_eq!(
        all["format_version"], FORMAT,
        "rustdoc's format has changed"
    );
    all
}

/// Where the aliases of other crates are that stand for no bare number, and why.
const ALIASES: [&str; 8] = [
    // A level of the kernel's locks.
    "carrick_sync::level::",
    // A list of who waits for a time.
    "carrick_sync::gate::Timers",
    // And of who waits for so much CPU time.
    "carrick_sync::gate::meter::Meters",
    // A listener, and what has a port for one.
    "carrick_net::listener::Its",
    // Who has which port.
    "carrick_net::listener::Net",
    // Memory for one more who has a port.
    "carrick_net::ports::Room",
    // Whom a port lets in beside its owner.
    "carrick_net::ports::Lets",
    // Shared numbers have rules of their own: `disallowed-types` in `clippy.toml`.
    "core::sync::atomic::Atomic",
];
const NUMBERS: [&str; 12] = [
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
];
/// Every bare number that is somewhere in a type.
fn numbers(all: &Value, ty: &Value, found: &mut Vec<String>) {
    match ty {
        Value::Array(parts) => parts.iter().for_each(|part| numbers(all, part, found)),
        Value::Object(parts) => {
            for (key, part) in parts {
                match key.as_str() {
                    "primitive" => found.extend(
                        part.as_str()
                            .filter(|name| NUMBERS.contains(name))
                            .map(str::to_owned),
                    ),
                    // Where something is, and not what it is.
                    "raw_pointer" => {}
                    "resolved_path" => {
                        let path = part["path"].as_str().unwrap();
                        if path.ends_with("NonNull") || path.ends_with("Atomic") {
                            continue;
                        }
                        let stands_for = &all["index"][&id(&part["id"])]["inner"]["type_alias"];
                        numbers(all, &stands_for["type"], found);
                        let known = &all["paths"][&id(&part["id"])];
                        if known["kind"] == "type_alias" && known["crate_id"] != 0 {
                            let path = known["path"].as_array().unwrap().iter();
                            let path: Vec<_> = path.filter_map(Value::as_str).collect();
                            let path = path.join("::");
                            if !ALIASES.iter().any(|known| path.starts_with(known)) {
                                found.push(path)
                            }
                        }
                        numbers(all, &part["args"], found);
                    }
                    // The length of an array is a number in a string, and all else in here is another type.
                    _ => numbers(all, part, found),
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}
/// An item's number is one here, and a string where it's the key.
fn id(id: &Value) -> String {
    id.to_string()
}
fn ids(all: &Value) -> impl Iterator<Item = String> {
    all.as_array().into_iter().flatten().map(id)
}

/// Where, which item, and what is wrong with it.
type Finding = (String, u64, String, String);
fn say(item: &Value, what: &str) -> Finding {
    let span = &item["span"];
    (
        span["filename"].as_str().unwrap_or_default().to_owned(),
        span["begin"][0].as_u64().unwrap_or_default(),
        name(item).to_owned(),
        what.to_owned(),
    )
}
/// An implementation has its trait's.
fn name(item: &Value) -> &str {
    let of = [&item["name"], &item["inner"]["impl"]["trait"]["path"]];
    of.into_iter().find_map(Value::as_str).unwrap_or_default()
}
/// What an implementation says that its trait doesn't: the trait's arguments, and whose it is if there are any. `impl
/// Record for u32` moves no number.
fn chosen(all: &Value, item: &Value, found: &mut Vec<String>) {
    let ours = &item["inner"]["impl"];
    if ours["trait"].is_null() || ours["is_synthetic"] == true || !ours["blanket_impl"].is_null() {
        return;
    }
    let args = &ours["trait"]["args"];
    numbers(all, args, found);
    let some = &args["angle_bracketed"]["args"];
    if some.as_array().is_some_and(|args| !args.is_empty()) {
        numbers(all, &ours["for"], found)
    }
}

/// Why an item may have bare numbers.
struct Exception<'a> {
    /// For now only, and which issue ends that.
    until: Option<&'a str>,
    /// What the numbers are, up to an empty line.
    why: String,
}
impl<'a> Exception<'a> {
    fn of(item: &'a Value) -> Option<Self> {
        let docs = item["docs"].as_str()?;
        let mut lines = docs.lines().map(str::trim);
        let first = lines.find_map(|line| line.strip_prefix("Bare"))?;
        let (until, first) = first.split_once(':')?;
        let rest = lines.take_while(|line| !line.is_empty());
        let why: Vec<_> = [first].into_iter().chain(rest).collect();
        Some(Exception {
            until: (!until.is_empty()).then_some(until),
            why: why.join(" ").trim().to_owned(),
        })
    }
    fn is_good(&self) -> bool {
        let number = |until: &str| {
            let digits = until.strip_prefix(" until #");
            digits.is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
        };
        !self.why.is_empty() && self.until.is_none_or(number)
    }
    /// The fields that it names, if it's a type's.
    fn names(&self) -> impl Iterator<Item = &str> {
        self.why.split('`').skip(1).step_by(2)
    }
}

/// What nobody has excused, and what is excused only until it has a type.
#[derive(Default)]
struct Found {
    wrong: BTreeSet<Finding>,
    until: BTreeSet<Finding>,
}
fn findings(all: &Value) -> Found {
    let index = all["index"].as_object().unwrap();
    let ours = || index.iter().filter(|(_, item)| item["crate_id"] == 0);
    let mut dictated = BTreeSet::new();
    let mut owner = BTreeMap::new();
    let mut defines = BTreeSet::new();
    for (number, item) in ours() {
        let inner = &item["inner"];
        if !inner["impl"]["trait"].is_null() {
            dictated.extend(ids(&inner["impl"]["items"]));
        }
        let kind = &inner["struct"]["kind"];
        let fields: Vec<_> = ids(&kind["tuple"])
            .chain(ids(&kind["plain"]["fields"]))
            .collect();
        let says_something = |field: &&String| {
            let ty = &index.get(*field).unwrap_or(&Value::Null)["inner"]["struct_field"];
            let path = ty["resolved_path"]["path"].as_str().unwrap_or_default();
            !path.ends_with("PhantomData")
        };
        if let [one] = fields.iter().filter(says_something).collect::<Vec<_>>()[..] {
            defines.insert(one.clone());
        }
        owner.extend(fields.into_iter().map(|field| (field, number.clone())));
    }

    let mut found = Found::default();
    // Which item, and which of its fields.
    let mut excused = BTreeSet::new();
    for (number, item) in ours() {
        let inner = &item["inner"];
        let mut bare = Vec::new();
        if dictated.contains(number) {
            numbers(all, &inner["assoc_type"]["type"], &mut bare);
        }
        chosen(all, item, &mut bare);
        if !dictated.contains(number) {
            numbers(all, &inner["function"]["sig"], &mut bare);
            numbers(all, &inner["function"]["generics"], &mut bare);
            if !defines.contains(number) && !name(item).starts_with('_') {
                numbers(all, &inner["struct_field"], &mut bare);
            }
        }
        if bare.is_empty() {
            continue;
        }
        let its_own = Exception::of(item).map(|why| (why, (number, "")));
        let its_types = || {
            let ty = owner.get(number)?;
            let why = Exception::of(&index[ty])?;
            let named = why.names().any(|field| field == name(item));
            named.then_some((why, (ty, name(item))))
        };
        let Some((why, place)) = its_own.or_else(its_types) else {
            found.wrong.insert(say(item, &bare.join(", ")));
            continue;
        };
        excused.insert(place);
        if why.until.is_some() && why.is_good() {
            found.until.insert(say(item, &why.why));
        }
    }
    for (number, item) in ours() {
        let Some(why) = Exception::of(item) else {
            continue;
        };
        if !why.is_good() {
            found.wrong.insert(say(
                item,
                "an exception that doesn't say why, or until when",
            ));
        }
        let mut names: Vec<_> = why.names().collect();
        if !item["inner"]["struct"].is_object() || names.is_empty() {
            names = vec![""];
        }
        if names
            .iter()
            .any(|field| !excused.contains(&(number, field)))
        {
            found.wrong.insert(say(item, "an exception for nothing"));
        }
    }
    found
}

/// One on each line.
fn list<'a>(found: impl Iterator<Item = &'a Finding>) -> String {
    found
        .map(|(file, line, name, what)| format!("{file}:{line}: {name}: {what}\n"))
        .collect()
}
/// Each needs a type of its own, or a line that says what it is.
#[test]
fn nobody_passes_a_bare_number() {
    let found = LINTED.map(|package| findings(&read(&root(), package)));
    let wrong: Vec<_> = found.iter().flat_map(|found| &found.wrong).collect();
    assert!(
        wrong.is_empty(),
        "{} bare numbers. Give each a type, or say what it is, as in `/// Bare: a count of pages.`\n{}",
        wrong.len(),
        list(wrong.iter().copied())
    );
    let until: Vec<_> = found.iter().flat_map(|found| &found.until).collect();
    let still = list(until.iter().copied());
    println!("{} wait for a type:\n{still}", until.len());
    assert_eq!(
        until.len(),
        UNTIL,
        "so many wait for a type. If there are fewer, count down in `UNTIL`:\n{still}"
    );
}
#[test]
fn each_example_is_found_and_nothing_else() {
    let examples = root().join("crates/carrick-ladder/tests/bare/examples.rs");
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("bare");
    fs::create_dir_all(&dir).unwrap();
    let manifest = format!(
        "[package]\nname = 'bare-examples'\nversion = '0.0.0'\nedition = '2024'\n\
         [lib]\npath = '{}'\n[workspace]\n",
        examples.display()
    );
    fs::write(dir.join("Cargo.toml"), manifest).unwrap();
    fs::copy(
        root().join("rust-toolchain.toml"),
        dir.join("rust-toolchain.toml"),
    )
    .unwrap();
    let found = findings(&read(&dir, "bare-examples"));
    let text = fs::read_to_string(examples).unwrap();
    for (mark, found) in [("//~ ", found.wrong), ("//until ", found.until)] {
        let found: BTreeSet<_> =
            (found.into_iter().map(|(_, line, name, _)| (line, name))).collect();
        let marked: BTreeSet<_> = (1u64..)
            .zip(text.lines())
            .filter_map(|(n, line)| Some((n, line.split_once(mark)?.1.to_owned())))
            .collect();
        let missed: Vec<_> = marked.difference(&found).collect();
        let wrong: Vec<_> = found.difference(&marked).collect();
        assert!(
            missed.is_empty() && wrong.is_empty(),
            "{mark}: missed {missed:?}, and shouldn't have found {wrong:?}"
        );
    }
}

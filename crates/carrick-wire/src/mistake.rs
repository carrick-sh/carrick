//! Mistakes that are made on purpose, to see that a test notices them.
//!
//! They exist only in a build with `--cfg carrick_planted`. There every hook is in the code, and at most
//! one is on. In every other build [`wrong!`](crate::wrong!) is `false`, and only a test compiles a list.

/// One mistake, and the tests that must notice it.
#[derive(Clone, Copy, Debug)]
pub struct Planted {
    /// `crate_name::Name`.
    pub name: &'static str,
    /// The module that it's listed in, as `crate_name::mistakes` or `crate_name::mistakes::list`.
    pub list: &'static str,
    /// All of them must notice.
    pub tests: &'static [Witness],
    /// The only kind of CPU where it shows, as in [`std::env::consts::ARCH`]. x86-64 makes up for many a
    /// missing barrier, and a CPU layer runs only on its own. `"miri"` is for what no CPU shows every time, and
    /// `"aarch64-linux"` for what a Mac can't run.
    ///
    /// [`std::env::consts::ARCH`]: https://doc.rust-lang.org/std/env/consts/constant.ARCH.html
    pub only_on: Option<&'static str>,
    /// It takes long, and nobody has to stand still for it.
    pub beside: Option<Beside>,
}
/// Why the runner lets long runs go beside each other, though everything with a machine has its turn alone. Each keeps so many cores busy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Beside {
    /// `only_waits`: with this mistake the test waits for a limit. The runner takes nobody's word for it, and names those that don't wait.
    Waits { cores: usize },
    /// `only_builds`: the test asks Cargo for a kernel, and has no machine. The runner refuses one whose program could start one.
    Builds { cores: usize },
}
impl Planted {
    /// What stands for it in a boot record.
    pub const fn number(&self) -> u32 {
        mistake_number(self.name)
    }
}

/// A test that must fail with a mistake, and how one knows that it failed for that reason.
#[derive(Clone, Copy, Debug)]
pub struct Witness {
    /// As `package test::path`.
    pub test: &'static str,
    /// A few words that it says only then, on one line.
    pub says: &'static str,
    /// Optional platform filter for this witness alone (e.g. `"linux"` when a test compares against native Linux). `"github"` is for what
    /// a test does only on GitHub's machines, because it's root there. Elsewhere the runner says that it leaves the mistake out.
    pub only_on: Option<&'static str>,
}

/// A name in 32 bits (FNV-1a). Never 0, which means that nothing is planted. The runner sees to it that
/// no two mistakes share one.
pub const fn mistake_number(name: &str) -> u32 {
    let (mut left, mut hash) = (name.as_bytes(), 0x811c_9dc5u32);
    while let Some((byte, rest)) = left.split_first() {
        hash = (hash ^ *byte as u32).wrapping_mul(0x0100_0193);
        left = rest;
    }
    hash | 1
}

#[cfg(not(carrick_planted))]
mod build {
    /// The number of the mistake that is on. 0 is none, and here it always is.
    pub const fn planted() -> u32 {
        0
    }
    /// For a CPU layer's first lines, before any hook: what its boot record says. False if this build can't do that, and it
    /// can't plant anything.
    #[must_use]
    pub fn plant(number: u32) -> bool {
        super::without_mistakes(number)
    }

    /// Is this mistake on? Goes where it would be made. Its name is in the crate's own `mistakes.rs`.
    #[macro_export]
    macro_rules! wrong {
        ($name:ident) => {
            false
        };
    }
}
#[cfg(carrick_planted)]
mod build {
    use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

    static NOW: AtomicU32 = AtomicU32::new(0);

    /// The number of the mistake that is on. 0 is none.
    ///
    /// A guest is told by its boot record. A host process looks into its environment, once.
    pub fn planted() -> u32 {
        #[cfg(not(target_os = "none"))]
        {
            extern crate std;
            static ASKED: std::sync::Once = std::sync::Once::new();
            ASKED.call_once(|| {
                if let Ok(name) = std::env::var("CARRICK_PLANTED") {
                    let _always = plant(super::mistake_number(&name));
                }
            });
        }
        NOW.load(Relaxed)
    }
    /// For a CPU layer's first lines, before any hook: what its boot record says. False if this build can't do that, and it
    /// always can.
    #[must_use]
    pub fn plant(number: u32) -> bool {
        NOW.store(number, Relaxed);
        true
    }

    /// Is this mistake on? Goes where it would be made. Its name is in the crate's own `mistakes.rs`.
    #[expect(
        clippy::crate_in_macro_def,
        reason = "a mistake is in the list of the crate that has the hook"
    )]
    #[macro_export]
    macro_rules! wrong {
        ($name:ident) => {
            $crate::planted() == crate::mistakes::$name
        };
    }
}
pub use build::*;

/// Can a build that has no mistakes do what its boot record says? Only if that wants none. If nobody heard of it, a test would pass, and
/// look as if it didn't notice the mistake.
#[cfg(any(test, not(carrick_planted)))]
fn without_mistakes(number: u32) -> bool {
    number == 0 || crate::wrong!(NobodyHearsThatNoneIsPlanted)
}
#[cfg(test)]
#[test]
fn a_build_without_mistakes_takes_none() {
    assert!(
        without_mistakes(0),
        "a kernel without mistakes doesn't start"
    );
    assert!(!without_mistakes(1), "nobody hears that it isn't planted");
}

/// A crate's list: what can go wrong in it, which tests notice, and what they say then.
///
/// ```
/// carrick_wire::mistakes! {
///     /// The tail is published before what it points to.
///     TailRelaxed => ["carrick-wire a_ring_keeps_its_order" says "read before it was written"]
///         only_on "aarch64";
/// }
/// ```
/// Nobody would ever try a mistake for a CPU that we don't have, so that isn't a list:
/// ```compile_fail
/// carrick_wire::mistakes! {
///     /// The tail is published before what it points to.
///     TailRelaxed => ["carrick-wire a_ring_keeps_its_order" says "read before it was written"]
///         only_on "arm64";
/// }
/// ```
#[macro_export]
macro_rules! mistakes {
    ($($(#[$about:meta])* $name:ident =>
        [$($test:literal says $words:literal $(only_on $wcpu:tt)?),+ $(,)?] $(only_on $cpu:tt)? $(only_waits $cores:literal)? $(only_builds $many:literal)?;)+) => {
        $($($crate::mistakes!(@known $cpu);)? $($($crate::mistakes!(@known_witness $wcpu);)?)+)+
        // What `wrong!` may name.
        $(
            $(#[$about])*
            #[cfg(carrick_planted)]
            #[expect(non_upper_case_globals, reason = "a mistake is called the same everywhere")]
            pub const $name: u32 = $crate::mistake_number($crate::mistakes!(@name $name));
        )+
        /// All of them, with the tests that notice each.
        #[cfg(any(carrick_planted, test))]
        pub const MISTAKES: &[&[$crate::Planted]] = &[&[$($crate::Planted {
            name: $crate::mistakes!(@name $name),
            list: module_path!(),
            tests: &[$($crate::Witness {
                test: $test,
                says: $words,
                only_on: $crate::mistakes!(@cpu $($wcpu)?),
            }),+],
            only_on: $crate::mistakes!(@cpu $($cpu)?),
            beside: $crate::mistakes!(@beside $(waits $cores)? $(builds $many)?),
        }),+]];
    };
    (@name $name:ident) => { concat!(env!("CARGO_CRATE_NAME"), "::", stringify!($name)) };
    (@cpu) => { None };
    (@cpu $cpu:tt) => { Some($cpu) };
    (@beside) => { None };
    (@beside waits $cores:literal) => { Some($crate::Beside::Waits { cores: $cores }) };
    (@beside builds $cores:literal) => { Some($crate::Beside::Builds { cores: $cores }) };
    (@known "aarch64") => {};
    (@known "aarch64-linux") => {};
    (@known "x86_64") => {};
    (@known "miri") => {};
    (@known $cpu:tt) => {
        compile_error!("a mistake shows only on \"aarch64\", on \"aarch64-linux\", on \"x86_64\", or under \"miri\"");
    };
    (@known_witness "linux") => {};
    (@known_witness "github") => {};
    (@known_witness $cpu:tt) => {
        $crate::mistakes!(@known $cpu);
    };
}

/// The mistakes of one of the lists that [`mistakes_of!`](crate::mistakes_of!) joins. If that joins others itself, it
/// doesn't compile, because all of them but one would get lost:
/// ```compile_fail,E0080
/// const BOTH: &[carrick_wire::Planted] = carrick_wire::not_joined(&[&[], &[]]);
/// ```
#[expect(
    clippy::panic,
    reason = "it stops the build, and nothing calls it later"
)]
pub const fn not_joined(list: &'static [&'static [Planted]]) -> &'static [Planted] {
    match list {
        [all] => all,
        _ => panic!("this list joins others itself: join those here instead"),
    }
}

/// The mistakes of a crate that has a list for each part of its code. [`wrong!`](crate::wrong!) finds a name in any of
/// them, and a mistake is called the same whichever list it's in.
///
/// ```
/// mod mistakes {
///     mod ring {
///         carrick_wire::mistakes! {
///             /// The tail is published before what it points to.
///             TailRelaxed => ["carrick-wire a_ring_keeps_its_order" says "read before it was written"];
///         }
///     }
///     carrick_wire::mistakes_of!(ring);
/// }
/// # fn main() {
/// assert!(!carrick_wire::wrong!(TailRelaxed));
/// # }
/// ```
#[macro_export]
macro_rules! mistakes_of {
    ($($list:ident),+ $(,)?) => {
        $(#[cfg(carrick_planted)] pub use $list::*;)+
        /// All of them, with the tests that notice each.
        #[cfg(any(carrick_planted, test))]
        pub const MISTAKES: &[&[$crate::Planted]] = &[$($crate::not_joined($list::MISTAKES)),+];
    };
}

/// The ordering that is needed, and the mistake that relaxes it.
///
/// ```
/// use core::sync::atomic::Ordering::Release;
/// assert_eq!(carrick_wire::order!(Release, TailRelaxed), Release);
/// ```
#[macro_export]
macro_rules! order {
    ($right:expr, $name:ident) => {
        if $crate::wrong!($name) {
            ::core::sync::atomic::Ordering::Relaxed
        } else {
            $right
        }
    };
}

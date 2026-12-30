//! What is known, and what isn't.
use carrick_inspect::Cut;
use std::fmt;

/// A fact of a run or of one sample, or why nobody knows it.
///
/// **Nothing here makes a number of what isn't known:** no default, no `unwrap_or`, and no zero. Whoever wants the value has to say in a `match` what
/// happens without it. An answer that looked right and was wrong began with such a zero four times (#5455).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Known<T> {
    /// It is this.
    Is(T),
    /// Nobody knows it.
    Not(WhyNot),
}
impl<T> Known<T> {
    /// The same of what is made from it. What isn't known stays so.
    pub fn map<U>(self, with: impl FnOnce(T) -> U) -> Known<U> {
        match self {
            Known::Is(value) => Known::Is(with(value)),
            Known::Not(why) => Known::Not(why),
        }
    }
    /// It is this, or it isn't known because of that.
    pub fn or_not(value: Option<T>, why: WhyNot) -> Known<T> {
        value.map_or(Known::Not(why), Known::Is)
    }
}
/// Why nobody knows something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhyNot {
    /// The script never wanted to know.
    TheScriptDidntAsk,
    /// Nobody looked there.
    NobodyLooked,
    /// Whoever looked didn't go by a clock, or not for any time.
    NoClock,
    /// Whoever looked couldn't say it.
    NobodyCouldSay,
    /// An idle CPU runs no thread.
    NoThread,
    /// The CPU was idle or in a program, so nobody had called anything in the kernel.
    NotInTheKernel,
    /// The stack ends there.
    NobodyCalledIt,
    /// Nobody could follow the stack that far.
    StackCut(Cut),
    /// Some were missed that nobody could count.
    NobodyCouldCount,
}
impl fmt::Display for WhyNot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WhyNot::TheScriptDidntAsk => "the script didn't ask",
            WhyNot::NobodyLooked => "nobody looked",
            WhyNot::NoClock => "nobody looked by a clock",
            WhyNot::NobodyCouldSay => "whoever looked couldn't say",
            WhyNot::NoThread => "an idle CPU has none",
            WhyNot::NotInTheKernel => "that CPU wasn't in the kernel",
            WhyNot::NobodyCalledIt => "the stack ends there",
            WhyNot::StackCut(Cut::NoTable) => "the stack was cut: no table",
            WhyNot::StackCut(Cut::TableTooHard) => "the stack was cut: a table that is too hard",
            WhyNot::StackCut(Cut::NoCallThere) => "the stack was cut: no call there",
            WhyNot::StackCut(Cut::OutsideTheStack) => "the stack was cut: outside of the stack",
            WhyNot::StackCut(Cut::TooDeep) => "the stack was cut: too deep",
            WhyNot::NobodyCouldCount => "nobody could count all that were missed",
        })
    }
}

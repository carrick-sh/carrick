//! What happened in one order of a model, in the words of whoever did it. In any other build `note!` is
//! nothing.

/// A line in the model's story of what happened.
macro_rules! note {
    ($what:expr) => {{
        #[cfg(test)]
        $crate::story::note($what);
    }};
}

#[cfg(test)]
pub(crate) use for_tests::*;
#[cfg(test)]
mod for_tests {
    use std::{cell::RefCell, string::String, vec::Vec};

    std::thread_local! {
        /// Loom runs all its threads on one.
        static STORY: RefCell<Option<Vec<(String, &'static str)>>> = const { RefCell::new(None) };
    }
    /// Starts a new story.
    pub fn tell() {
        STORY.with(|s| *s.borrow_mut() = Some(Vec::new()))
    }
    pub fn story() -> Vec<(String, &'static str)> {
        STORY.with(|s| s.borrow().clone().unwrap_or_default())
    }
    pub fn note(what: &'static str) {
        STORY.with(|s| {
            if let Some(story) = &mut *s.borrow_mut() {
                story.push((std::format!("{:?}", loom::thread::current().id()), what))
            }
        })
    }
    /// Did the thread that asks do this? It then happened before whatever it does next.
    pub fn did(what: &str) -> bool {
        let me = std::format!("{:?}", loom::thread::current().id());
        story().iter().any(|(who, did)| *who == me && *did == what)
    }
}

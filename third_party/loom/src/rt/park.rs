//! `park` and `unpark`: a token for each thread. Both are steps of their own, because it matters
//! which comes first. Two `unpark`s before a `park` leave one token. With a `park` between them, there
//! are two.
use crate::rt::{self, object, thread, Access, Accesses, Location, VersionVec};
use carrick_wire::wrong;

/// One thread's token.
#[derive(Debug, Default)]
pub(super) struct State {
    /// What those who left it had done before. `park` takes it.
    token: Option<VersionVec>,

    /// Which of them came before a `park` decides what it sees. Among themselves they can change
    /// places.
    unparks: Accesses,

    parks: Accesses,
}

#[derive(Debug, Copy, Clone, PartialEq)]
pub(super) enum Action {
    Park,
    Unpark,
}

fn of(thread: Option<thread::Id>) -> object::Ref<State> {
    rt::execution(|execution| {
        let thread = thread.unwrap_or_else(|| execution.threads.active_id());
        let objects = &mut execution.objects;
        let parker = &mut execution.threads[thread].parker;
        *parker.get_or_insert_with(|| objects.insert(State::default()))
    })
}

/// Sleeps until there is a token, and takes it.
pub(crate) fn park(location: Location) {
    let state = of(None);
    let none = rt::execution(|execution| state.get(&execution.objects).token.is_none());
    state.branch_disable(Action::Park, none, location);

    rt::execution(|execution| {
        let token = state.get_mut(&mut execution.objects).token.take();
        let token = token.expect("[loom internal bug] woken without a token");
        execution.threads.active_mut().causality.join(&token);
    })
}

/// Leaves a token for `thread`.
pub(crate) fn unpark(thread: thread::Id, location: Location) {
    let state = of(Some(thread));
    state.branch_action(Action::Unpark, location);

    rt::execution(|execution| {
        let token = &mut state.get_mut(&mut execution.objects).token;
        let token = token.get_or_insert_with(VersionVec::new);
        token.join(&execution.threads.active().causality);

        let thread = &mut execution.threads[thread];
        let waits = thread.operation.as_ref().map(|o| o.object()) == Some(state.erase());
        if (waits || wrong!(UnparkEndsAJoin)) && thread.is_blocked() {
            thread.set_runnable();
        }
    })
}

impl State {
    pub(super) fn dependent_accesses(&self, action: Action) -> impl Iterator<Item = &Access> {
        match action {
            Action::Park => self.unparks.iter(),
            Action::Unpark => self.parks.iter(),
        }
    }

    pub(super) fn set_last_access(
        &mut self,
        action: Action,
        thread: thread::Id,
        path_id: usize,
        version: &VersionVec,
    ) {
        match action {
            Action::Park => self.parks.set(thread, path_id, version),
            Action::Unpark => self.unparks.set(thread, path_id, version),
        }
    }
}

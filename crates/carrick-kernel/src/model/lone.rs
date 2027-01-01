//! A process for a personality's own unit tests, which have neither a kernel nor a program.
use crate::{Container, Process, ProcessRole, ThreadId, process::ProcessId};
use carrick_arch::Pages;
use carrick_mem::{Ref, Space, Sys, TakeError, Tally};
use carrick_sync::{At, Top};

/// It has no thread and never gets one. Somebody can end it, and then it says so. Its memory doesn't know it: a program has its memory only from its
/// first thread on.
///
/// # Errors
/// If there is no memory.
pub fn a_process<S: Sys>(
    at: &mut At<'_, Top>,
    role: Ref<dyn ProcessRole<S>>,
) -> Result<Ref<Process<S>>, TakeError> {
    let containers = crate::pool::<S, Container<S>>(at)?;
    let processes = crate::pool::<S, Process<S>>(at)?;
    let tally = Tally::new(at)?;
    let container = Ref::new(at, containers, Container::new(tally, None))?;
    let space = Space::new_for(at, container.tally())?;
    let id = ProcessId::of(ThreadId::NONE.next());
    let process = Process::new(id, role, space, container, Some(Ok(())), Pages(0));
    drop(process.members.with(at, |members, _| members.memory.take()));
    Ref::new(at, processes, process)
}

use crate::rt::{thread, MAX_THREADS};
use carrick_wire::wrong;

/// A set of threads: bit `i` is thread `i`.
type Threads = u8;

const _: () = assert!(MAX_THREADS <= Threads::BITS as usize);

/// How often a thread may yield while another doesn't move. The next time, it waits for that one.
const PATIENCE: u8 = 4;

/// Who has to wait for whom, so that a loop with `yield_now` ends.
///
/// Two threads that spin until a third has done something could take turns for ever. So if a thread
/// has yielded [`PATIENCE`] times, and another could have run all the time since but never did, then
/// the first waits at its next yield until that one has made a step. This is the fair scheduler of
/// "Fair stateless model checking" (Musuvathi and Qadeer, 2008).
///
/// It leaves out orders in which a thread yields more often than that while another, which could go
/// on, doesn't move. No checker can try all of those, because there is no end to them.
#[derive(Debug, Default)]
pub(crate) struct Fair {
    /// Those that could go on when we last looked.
    enabled: Threads,

    of: [Of; MAX_THREADS],
}

/// What we know about one thread. Those that have run since are in none of the sets.
#[derive(Debug, Default, Clone, Copy)]
struct Of {
    /// How often it has yielded since we began to count.
    yields: u8,

    /// Could go on, all the time since then.
    idle: Threads,

    /// This one took away what they needed, since then.
    stopped: Threads,

    /// It doesn't go on while one of these can.
    waits_for: Threads,
}

impl Fair {
    /// The active thread has made its step, and somebody is about to be chosen.
    pub(super) fn before_step(&mut self, threads: &thread::Set) {
        let enabled = threads
            .iter()
            .filter(|(_, th)| th.is_runnable() || th.is_yield())
            .fold(0, |all, (id, _)| all | bit(id));

        self.of[threads.active_id().as_usize()].stopped |= self.enabled & !enabled;
        for of in &mut self.of {
            of.idle &= enabled;
        }
        self.enabled = enabled;
    }

    /// The active thread yields.
    pub(super) fn yields(&mut self, threads: &thread::Set) {
        self.before_step(threads);

        let id = threads.active_id();
        let of = &mut self.of[id.as_usize()];
        of.yields += 1;
        if of.yields > if wrong!(NoPatience) { 1 } else { PATIENCE } {
            of.waits_for |= (of.idle | of.stopped) & !bit(id);
            of.yields = 1;
        }
        if of.yields == 1 {
            of.idle = self.enabled & !bit(id);
            of.stopped = 0;
        }
    }

    /// This one makes the next step.
    pub(super) fn steps(&mut self, id: thread::Id) {
        for of in &mut self.of {
            of.idle &= !bit(id);
            of.stopped &= !bit(id);
            of.waits_for &= !bit(id);
        }
    }

    pub(super) fn must_wait(&self, id: thread::Id) -> bool {
        self.of[id.as_usize()].waits_for & self.enabled != 0 && !wrong!(NobodyIsFair)
    }
}

fn bit(id: thread::Id) -> Threads {
    1 << id.as_usize()
}

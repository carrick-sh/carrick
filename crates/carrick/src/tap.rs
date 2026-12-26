//! This process's own standard input, lent to its programs.
//!
//! Others read it too, so we may not change it, and a read of it may wait for as long as it likes. One thread does that for all
//! programs. It sleeps in `poll`, and reads only if somebody wants bytes and there are some. What nobody wants stays where it is.
//!
//! ```text
//! in line --there is something--> the thread reads --> filled --> answered
//!       \------------------------------\--------------cut-------> answered: `Closed`
//! ```
//! Which input a descriptor belongs to is worked out once when it is lent ([`Tap::lend_placed`]), and kept as an [`InputId`]. Each input
//! owns its own line of waiting programs, leftover bytes, and in-flight close. The thread polls all waiting descriptors of each
//! input in turn, and reads into memory of its own. So once a request is cut, a read that hangs holds nothing of the machine. It can
//! hang if somebody else was faster. What it has read for a request that was cut, the next program on that same input gets first.
#[cfg(target_os = "linux")]
use crate::stdio::{FileNode, same_open_file};
use crate::{
    link::{ReplyTo, Room},
    lock,
    reactor::{Patience, Wake, Woken, refused, try_ready, until_ready, went},
    stdio::{InputKey, InputPlace},
};
use carrick_wire::{HostError, wrong};
use std::{
    collections::{BTreeMap, VecDeque},
    fs::File,
    io::{self, ErrorKind, Read},
    mem::take,
    ops::Bound,
    os::fd::{AsRawFd, RawFd},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
};

/// At most this many dormant matchable inputs (inputs no running program still holds) may keep leftover bytes at once.
/// Each dormant entry keeps one host file descriptor open (plus up to 64 KiB of bytes), so 16 stays well below macOS's
/// 256-descriptor default limit and caps idle leftovers at 1 MiB. Live inputs keep their leftover bytes without this cap
/// and without holding an extra file descriptor.
const MOST_KEPT_RESTS: usize = 16;

/// Which lent input a program reads from, worked out once when the input is lent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct InputId(u64);

/// Keeps an [`InputId`] live in [`Known`] for as long as any [`Loan`] or leftover bytes exist for it.
struct Group {
    id: InputId,
    /// Whether another loan can ever match this input. Unmatchable inputs never keep leftover bytes.
    matchable: bool,
    /// Whether this input is a pipe or named pipe (FIFO).
    is_pipe: bool,
}

struct Known {
    last: u64,
    by_place: BTreeMap<InputKey, Weak<Group>>,
    #[cfg(target_os = "linux")]
    open_files: BTreeMap<FileNode, Vec<OpenGroup>>,
    prune_at: usize,
}
#[cfg(target_os = "linux")]
struct OpenGroup {
    group: Weak<Group>,
    files: Vec<Weak<File>>,
}
impl Default for Known {
    fn default() -> Known {
        Known {
            last: 0,
            by_place: BTreeMap::new(),
            #[cfg(target_os = "linux")]
            open_files: BTreeMap::new(),
            prune_at: 64,
        }
    }
}
impl Known {
    fn next_id(&mut self) -> io::Result<InputId> {
        let id = self
            .last
            .checked_add(1)
            .ok_or_else(|| io::Error::other("too many lent inputs"))?;
        self.last = id;
        Ok(InputId(id))
    }
    fn len(&self) -> usize {
        #[cfg(target_os = "linux")]
        {
            self.by_place.len().saturating_add(self.open_files.len())
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.by_place.len()
        }
    }
    fn maybe_prune(&mut self) {
        if self.len() < self.prune_at {
            return;
        }
        self.by_place.retain(|_, group| group.strong_count() > 0);
        #[cfg(target_os = "linux")]
        self.open_files.retain(|_, groups| {
            groups.retain_mut(|entry| {
                if entry.group.strong_count() == 0 {
                    return false;
                }
                entry.files.retain(|file| file.strong_count() > 0);
                !entry.files.is_empty()
            });
            !groups.is_empty()
        });
        self.prune_at = self.len().saturating_mul(2).max(64);
    }
}

pub(crate) struct Tap {
    /// Decides which [`InputId`] a newly lent descriptor belongs to. Never taken under [`Tap::now`] or by [`Tap::end`].
    known: Mutex<Known>,
    /// Per-input lines, leftover bytes, and in-flight answers. Never makes a host call (nor drops a descriptor) while held.
    now: Arc<Mutex<Now>>,
    wake: Wake,
}
/// What one program was lent: this process's input, under a descriptor of its own and its decided [`InputId`].
pub(crate) struct Loan {
    now: Weak<Mutex<Now>>,
    group: Arc<Group>,
    file: Arc<File>,
    /// It is taken back, and the program gets nothing from it any more. Only for whoever has the lock of [`Tap::now`].
    is_over: AtomicBool,
}
impl Loan {
    fn id(&self) -> InputId {
        self.group.id
    }
}
impl Drop for Loan {
    fn drop(&mut self) {
        if !self.is_over.swap(true, Relaxed)
            && let Some(now) = self.now.upgrade()
        {
            let evicted = lock(&now).deactivate(self.id(), &self.file);
            drop(evicted);
        }
    }
}
/// Outcome of attempting one read in [`Tap::read`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadOutcome {
    /// Served a request or kept leftover bytes for the input.
    Served,
    /// The descriptor had nothing to read (`WouldBlock`); move the turn on so other inputs are not starved.
    WouldBlock,
    /// The ready waiter was no longer waiting; ask `poll` again without moving the turn.
    Stale,
}
#[derive(Default)]
struct Now {
    inputs: BTreeMap<InputId, Input>,
    /// Monotonic order so [`evict_dormant`](Now::evict_dormant) can evict the oldest dormant rest once [`MOST_KEPT_RESTS`] is full.
    rest_seq: u64,
    /// The thread is in a read.
    reading: bool,
    /// From now on, nobody gets anything any more.
    over: bool,
}
#[derive(Default)]
struct Input {
    /// Live [`Loan`]s whose programs have not ended or closed this input yet.
    active: usize,
    /// The first one that wants something gets it. The board sees to it that a program is in here once at most.
    line: VecDeque<Wish>,
    /// They were read for a program that is gone.
    rest: Option<Rest>,
    /// Bytes go into this one's memory, or its answer is on its way.
    filling: Option<Filling>,
}
impl Input {
    fn is_dormant(&self) -> bool {
        self.active == 0 && self.line.is_empty() && self.filling.is_none()
    }
    fn is_empty(&self) -> bool {
        self.is_dormant() && self.rest.is_none()
    }
}
struct Wish {
    of: Arc<Loan>,
    room: Room,
    /// Another waiter on this same pipe already read EOF (`0` bytes) after the OS had already reported this wish
    /// ready in the same round. On macOS, the first EOF read clears `select(2)` readiness for remaining readers of a
    /// named pipe even though they are still at EOF (#5112).
    eof_pending: bool,
}
/// Whether a program has already received an earlier piece of a kept [`Rest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RestState {
    /// No program has received any of these leftover bytes yet; evicted first when dormant.
    Unread,
    /// A program has already received an earlier piece; evicted last when dormant.
    PartiallyRead,
}
struct Rest {
    /// Keeps the input's [`Group`] alive while leftover bytes wait for the next program.
    _group: Arc<Group>,
    /// Keeps one descriptor open while this input is dormant so its inode and Linux open-file witness stay live.
    /// `None` while any live program holds a [`Loan`] for the input, so active inputs hold no extra descriptor.
    pin: Option<Arc<File>>,
    bytes: Vec<u8>,
    kept_at: u64,
    state: RestState,
}
impl Rest {
    fn from_loan(of: &Loan, bytes: Vec<u8>, state: RestState) -> Rest {
        Rest {
            _group: of.group.clone(),
            pin: None,
            bytes,
            kept_at: 0,
            state,
        }
    }
}
struct Filling {
    of: Arc<Loan>,
    /// The kernel has closed the input meanwhile. It hears so after the other answer.
    closed: Option<ReplyTo>,
}
/// Iterates `inputs` starting strictly after `after` and wrapping around, so each round takes fair turns.
fn inputs_after(
    inputs: &BTreeMap<InputId, Input>,
    after: Option<InputId>,
) -> impl Iterator<Item = (&InputId, &Input)> {
    let (head, tail) = match after {
        Some(last) if !wrong!(FirstInputAlwaysWins) => (
            inputs.range((Bound::Excluded(last), Bound::Unbounded)),
            inputs.range((Bound::Unbounded, Bound::Included(last))),
        ),
        _ => (
            inputs.range(..),
            inputs.range((Bound::Excluded(InputId(u64::MAX)), Bound::Unbounded)),
        ),
    };
    head.chain(tail)
}
impl Now {
    /// Checks that `ready` is still waiting on its input, returning `ready` and the read budget (capped to the front waiter's room).
    fn ready_wish(&self, ready: &Arc<Loan>) -> Option<(Arc<Loan>, usize)> {
        if wrong!(AsksHostForEachWaiter) {
            for input in self.inputs.values() {
                for wish in &input.line {
                    drop(InputPlace::same(&wish.of.file, &ready.file));
                }
            }
        }
        let input = self.inputs.get(&ready.id())?;
        let ready_wish = input.line.iter().find(|one| Arc::ptr_eq(&one.of, ready))?;
        let most = if wrong!(TheSecondGetsItFirst) {
            ready_wish.room.len()
        } else {
            let front_len = input.line.front().map_or(0, |front| front.room.len());
            if front_len > 0 {
                front_len
            } else {
                ready_wish.room.len()
            }
        };
        Some((ready_wish.of.clone(), most))
    }
    /// Nobody can cut it after this. The thread calls [`Tap::is_filled`] once it has its answer.
    fn takes(&mut self, of: &Arc<Loan>) -> Option<Room> {
        let input = self.inputs.get_mut(&of.id())?;
        let place = input.line.iter().position(|one| Arc::ptr_eq(&one.of, of))?;
        let Wish { of, room, .. } = input.line.remove(place)?;
        input.filling = Some(Filling { of, closed: None });
        Some(room)
    }
    /// Takes the first waiter in line for `id` so bytes arriving on a shared input always go in FIFO order.
    fn takes_front(&mut self, id: InputId) -> Option<Room> {
        let input = self.inputs.get_mut(&id)?;
        let Wish { of, room, .. } = input.line.pop_front()?;
        input.filling = Some(Filling { of, closed: None });
        Some(room)
    }
    /// Records that one live [`Loan`] for `id` ended. If the input becomes dormant with leftover bytes, pins `file`
    /// and enforces [`MOST_KEPT_RESTS`], returning evicted [`Rest`]s to drop outside [`Tap::now`].
    #[must_use]
    fn deactivate(&mut self, id: InputId, file: &Arc<File>) -> Vec<Rest> {
        if self.over {
            return Vec::new();
        }
        let Some(input) = self.inputs.get_mut(&id) else {
            return Vec::new();
        };
        input.active = input.active.saturating_sub(1);
        if input.is_dormant() {
            if let Some(rest) = &mut input.rest {
                if rest.pin.is_none() {
                    rest.pin = Some(file.clone());
                }
                return self.evict_dormant();
            }
            if input.is_empty() {
                self.inputs.remove(&id);
            }
        }
        Vec::new()
    }
    /// Bounds the number of dormant inputs keeping leftover bytes to [`MOST_KEPT_RESTS`].
    /// Untouched dormant inputs are evicted oldest-first before inputs that a stopped program had begun to read.
    #[must_use]
    fn evict_dormant(&mut self) -> Vec<Rest> {
        let mut evicted = Vec::new();
        let count_kept = |inputs: &BTreeMap<InputId, Input>| {
            inputs
                .values()
                .filter(|input| {
                    input.rest.is_some() && (input.is_dormant() || wrong!(ActiveInputLosesItsRest))
                })
                .count()
        };
        while count_kept(&self.inputs) > MOST_KEPT_RESTS {
            let victim = if wrong!(ActiveInputLosesItsRest) {
                self.inputs
                    .iter()
                    .filter_map(|(&key, input)| input.rest.as_ref().map(|one| (key, one.kept_at)))
                    .min_by_key(|&(_, kept_at)| kept_at)
                    .map(|(key, _)| key)
            } else {
                self.inputs
                    .iter()
                    .filter(|(_, input)| input.is_dormant())
                    .filter_map(|(&key, input)| {
                        input.rest.as_ref().map(|one| (key, one.state, one.kept_at))
                    })
                    .min_by_key(|&(_, state, kept_at)| (state, kept_at))
                    .map(|(key, _, _)| key)
            };
            let Some(victim_id) = victim else {
                break;
            };
            if let Some(input) = self.inputs.get_mut(&victim_id)
                && let Some(old) = input.rest.take()
            {
                evicted.push(old);
                if input.is_empty() {
                    self.inputs.remove(&victim_id);
                }
            }
        }
        evicted
    }
    /// Stores `rest` for `id` if the input can be matched and the machine is still live.
    /// Returns any rejected, replaced, or evicted [`Rest`]s and unused descriptor handle so the caller drops them outside [`Tap::now`].
    #[must_use]
    fn keep_rest(
        &mut self,
        id: InputId,
        mut rest: Rest,
        file: Arc<File>,
    ) -> (Vec<Rest>, Option<Arc<File>>) {
        let mut dropped = Vec::new();
        if self.over || !rest._group.matchable {
            dropped.push(rest);
            return (dropped, Some(file));
        }
        if wrong!(OneRestForAllInputs) {
            for input in self.inputs.values_mut() {
                if let Some(old) = input.rest.take() {
                    dropped.push(old);
                }
            }
            self.inputs.retain(|_, input| !input.is_empty());
        }
        if rest.kept_at == 0 {
            self.rest_seq = self.rest_seq.wrapping_add(1);
            rest.kept_at = self.rest_seq;
        }
        let input = self.inputs.entry(id).or_default();
        if let Some(old) = input.rest.take() {
            dropped.push(old);
        }
        let unused_file = if input.is_dormant() {
            rest.pin = Some(file);
            None
        } else {
            rest.pin = None;
            Some(file)
        };
        input.rest = Some(rest);
        dropped.extend(self.evict_dormant());
        (dropped, unused_file)
    }
}

impl Tap {
    pub fn new() -> io::Result<(Arc<Tap>, Woken)> {
        let (wake, woken) = Wake::new()?;
        let (known, now) = (Mutex::default(), Arc::default());
        Ok((Arc::new(Tap { known, now, wake }), woken))
    }
    /// Works out once which input `file` belongs to, outside [`Tap::now`].
    #[cfg(test)]
    pub fn lend(&self, file: File) -> io::Result<Arc<Loan>> {
        let place = InputPlace::of(&file)?;
        self.lend_placed(file, place)
    }
    /// Assigns an [`InputId`] for `file` using an already worked-out [`InputPlace`], outside [`Tap::now`].
    pub fn lend_placed(&self, file: File, place: InputPlace) -> io::Result<Arc<Loan>> {
        let file = Arc::new(file);
        let group = match place {
            InputPlace::Unique => {
                let mut known = lock(&self.known);
                let id = known.next_id()?;
                Arc::new(Group {
                    id,
                    matchable: false,
                    is_pipe: false,
                })
            }
            InputPlace::Known(key) => {
                let mut known = lock(&self.known);
                known.maybe_prune();
                if let Some(group) = known.by_place.get(&key).and_then(Weak::upgrade) {
                    group
                } else {
                    let id = known.next_id()?;
                    let group = Arc::new(Group {
                        id,
                        matchable: true,
                        is_pipe: matches!(key, InputKey::Pipe(_)),
                    });
                    known.by_place.insert(key, Arc::downgrade(&group));
                    group
                }
            }
            #[cfg(target_os = "linux")]
            InputPlace::OpenFile(node) => self.lend_open_file(node, &file)?,
        };
        let (is_over, old_pin) = {
            let mut now = lock(&self.now);
            if now.over {
                (true, None)
            } else {
                let input = now.inputs.entry(group.id).or_default();
                input.active = input.active.saturating_add(1);
                let old_pin = input.rest.as_mut().and_then(|rest| rest.pin.take());
                (false, old_pin)
            }
        };
        drop(old_pin);
        let is_over = AtomicBool::new(is_over);
        Ok(Arc::new(Loan {
            now: Arc::downgrade(&self.now),
            group,
            file,
            is_over,
        }))
    }
    #[cfg(target_os = "linux")]
    fn lend_open_file(&self, node: FileNode, file: &Arc<File>) -> io::Result<Arc<Group>> {
        let mut seen = Vec::new();
        loop {
            let pending: Vec<(Arc<Group>, Arc<File>)> = {
                let mut known = lock(&self.known);
                known.maybe_prune();
                let mut pending = Vec::new();
                if let Some(groups) = known.open_files.get_mut(&node) {
                    groups.retain_mut(|entry| {
                        let Some(group) = entry.group.upgrade() else {
                            return false;
                        };
                        entry.files.retain(|w| w.strong_count() > 0);
                        let Some(witness) = entry.files.iter().find_map(Weak::upgrade) else {
                            return false;
                        };
                        if !seen.contains(&group.id) {
                            pending.push((group, witness));
                        }
                        true
                    });
                    if groups.is_empty() {
                        known.open_files.remove(&node);
                    }
                }
                if pending.is_empty() {
                    let id = known.next_id()?;
                    let group = Arc::new(Group {
                        id,
                        matchable: true,
                        is_pipe: false,
                    });
                    let entry = OpenGroup {
                        group: Arc::downgrade(&group),
                        files: vec![Arc::downgrade(file)],
                    };
                    known.open_files.entry(node).or_default().push(entry);
                    return Ok(group);
                }
                pending
            };
            for (group, witness) in pending {
                if same_open_file(&witness, file) {
                    let mut known = lock(&self.known);
                    let groups = known.open_files.entry(node).or_default();
                    if let Some(entry) = groups
                        .iter_mut()
                        .find(|entry| entry.group.upgrade().is_some_and(|one| one.id == group.id))
                    {
                        entry.files.push(Arc::downgrade(file));
                    } else {
                        groups.push(OpenGroup {
                            group: Arc::downgrade(&group),
                            files: vec![Arc::downgrade(file)],
                        });
                    }
                    return Ok(group);
                }
                seen.push(group.id);
            }
        }
    }
    /// The kernel has one of these out at a time for each program.
    pub fn recv(&self, of: Arc<Loan>, room: Room) {
        let mut now = lock(&self.now);
        let is_over = of.is_over.load(Relaxed) && !wrong!(ALateRecvIsServed);
        if now.over || is_over {
            drop(now);
            return room.answer(refused(HostError::Closed));
        }
        let id = of.id();
        now.inputs.entry(id).or_default().line.push_back(Wish {
            of,
            room,
            eof_pending: false,
        });
        drop(now);
        self.wake.wake()
    }
    /// The program gets nothing more. Whoever calls this answers all that still waited for something, with [`HostError::Closed`]. If the
    /// thread has read something already and is just handing it over, that still comes.
    pub fn takes_back(&self, of: &Arc<Loan>) -> Vec<Room> {
        let (cut, evicted, wake) = {
            let mut now = lock(&self.now);
            let id = of.id();
            let Some(input) = now.inputs.get_mut(&id) else {
                of.is_over.store(true, Relaxed);
                return Vec::new();
            };
            // The kernel may have the bytes that we are still busy with, and have asked for more.
            if input.filling.is_some() && wrong!(ACloseSeesOnlyTheFirst) {
                of.is_over.store(true, Relaxed);
                return Vec::new();
            }
            let most = if wrong!(ACloseCutsOne) { 1 } else { usize::MAX };
            let mut cut = Vec::new();
            let mut left = VecDeque::with_capacity(input.line.len());
            for wish in take(&mut input.line) {
                if Arc::ptr_eq(&wish.of, of) && cut.len() < most {
                    cut.push(wish);
                } else {
                    left.push_back(wish);
                }
            }
            input.line = left;
            let wake = !cut.is_empty() && !input.line.is_empty();
            let evicted = if !of.is_over.swap(true, Relaxed) {
                now.deactivate(id, &of.file)
            } else {
                if now.inputs.get(&id).is_some_and(Input::is_empty) {
                    now.inputs.remove(&id);
                }
                Vec::new()
            };
            (cut, evicted, wake)
        };
        drop(evicted);
        if wake {
            self.wake.wake();
        }
        cut.into_iter().map(|wish| wish.room).collect()
    }
    /// The program needs its input no more. This never waits for whoever writes that.
    pub fn hang_up(&self, of: &Arc<Loan>, reply: ReplyTo) {
        for room in self.takes_back(of) {
            room.answer(refused(HostError::Closed))
        }
        let mut now = lock(&self.now);
        if let Some(input) = now.inputs.get_mut(&of.id())
            && let Some(filling) = &mut input.filling
            && Arc::ptr_eq(&filling.of, of)
            && !wrong!(TheCloseOvertakesTheBytes)
        {
            return filling.closed = Some(reply);
        }
        drop(now);
        reply.send(went(Ok(0)))
    }
    /// The thread's life, until [`end`](Tap::end).
    pub fn run(&self, woken: &mut Woken) {
        self.run_with(woken, |fds, patience| match patience {
            Patience::Wait => until_ready([], fds.iter().copied()),
            Patience::Now => try_ready([], fds.iter().copied()),
        })
    }
    fn run_with(&self, woken: &mut Woken, mut wait: impl FnMut(&[RawFd], Patience) -> Vec<bool>) {
        struct Waiter {
            of: Arc<Loan>,
            eof_pending: bool,
        }
        let mut bytes = Vec::new();
        let mut after: Option<InputId> = None;
        let mut fds = Vec::new();
        loop {
            woken.empty();
            let (with_rest, waiters): (Option<InputId>, Vec<Waiter>) = {
                let now = lock(&self.now);
                if now.over {
                    return;
                }
                let with_rest = inputs_after(&now.inputs, after).find_map(|(&id, input)| {
                    (input.rest.is_some() && !input.line.is_empty()).then_some(id)
                });
                let waiters = if with_rest.is_some() {
                    Vec::new()
                } else {
                    let waiter = |one: &Wish| Waiter {
                        of: one.of.clone(),
                        eof_pending: one.eof_pending,
                    };
                    match (
                        wrong!(OnlyFrontWaiterIsPolled),
                        wrong!(TheSecondGetsItFirst),
                    ) {
                        (true, _) => inputs_after(&now.inputs, after)
                            .filter_map(|(_, input)| input.line.front().map(waiter))
                            .collect(),
                        (false, true) => inputs_after(&now.inputs, after)
                            .flat_map(|(_, input)| input.line.iter().rev().map(waiter))
                            .collect(),
                        (false, false) => inputs_after(&now.inputs, after)
                            .flat_map(|(_, input)| input.line.iter().map(waiter))
                            .collect(),
                    }
                };
                (with_rest, waiters)
            };
            if let Some(id) = with_rest {
                if self.gives_the_rest(id) {
                    after = Some(id);
                }
                continue;
            }
            let has_eof = waiters.iter().any(|one| one.eof_pending);
            fds.clear();
            fds.extend(waiters.iter().map(|one| one.of.file.as_raw_fd()));
            fds.push(woken.as_raw_fd());
            let patience = if has_eof {
                Patience::Now
            } else {
                Patience::Wait
            };
            let ready = wait(&fds, patience);
            let chosen = waiters
                .iter()
                .zip(ready.iter().copied())
                .find(|(one, os_ready)| *os_ready || one.eof_pending);
            if let Some((chosen, os_ready)) = chosen {
                let id = chosen.of.id();
                let outcome = if os_ready {
                    let ready_siblings: Vec<Arc<Loan>> = if chosen.of.group.is_pipe {
                        waiters
                            .iter()
                            .zip(ready.iter().copied())
                            .filter(|(other, is_ready)| {
                                *is_ready
                                    && other.of.id() == id
                                    && !Arc::ptr_eq(&other.of, &chosen.of)
                            })
                            .map(|(other, _)| other.of.clone())
                            .collect()
                    } else {
                        Vec::new()
                    };
                    self.read_with_siblings(&chosen.of, &ready_siblings, &mut bytes)
                } else {
                    self.answer_eof(&chosen.of)
                };
                match outcome {
                    ReadOutcome::Served => after = Some(id),
                    ReadOutcome::WouldBlock if !wrong!(WouldBlockKeepsTurn) => after = Some(id),
                    ReadOutcome::WouldBlock | ReadOutcome::Stale => {}
                }
            }
        }
    }
    /// Answers a sibling waiter whose pipe was already reported ready at EOF without issuing a blocking `read`.
    fn answer_eof(&self, ready: &Arc<Loan>) -> ReadOutcome {
        let room = {
            let mut now = lock(&self.now);
            let Some(input) = now.inputs.get_mut(&ready.id()) else {
                return ReadOutcome::Stale;
            };
            let Some(place) = input
                .line
                .iter()
                .position(|one| Arc::ptr_eq(&one.of, ready) && one.eof_pending)
            else {
                return ReadOutcome::Stale;
            };
            let Some(Wish { of, room, .. }) = input.line.remove(place) else {
                return ReadOutcome::Stale;
            };
            input.filling = Some(Filling { of, closed: None });
            room
        };
        room.answer(went(Ok(0)));
        self.is_filled(ready.id(), None);
        ReadOutcome::Served
    }
    /// If some of this input was read for somebody who is gone.
    fn gives_the_rest(&self, id: InputId) -> bool {
        let (mut rest, room) = {
            let mut now = lock(&self.now);
            let Some(input) = now.inputs.get_mut(&id) else {
                return false;
            };
            if input.rest.is_none() || input.line.is_empty() {
                return false;
            }
            let Some(rest) = input.rest.take() else {
                return false;
            };
            let Some(Wish { of, room, .. }) = input.line.pop_front() else {
                input.rest = Some(rest);
                return false;
            };
            input.filling = Some(Filling { of, closed: None });
            (rest, room)
        };
        let count = room.fill(&rest.bytes);
        rest.bytes.drain(..count);
        if count > 0 {
            rest.state = RestState::PartiallyRead;
        }
        let left = Some(rest).filter(|rest| !rest.bytes.is_empty() && !wrong!(TheRestIsLost));
        self.is_filled(id, left);
        true
    }
    /// One read for `ready` (which `poll`/`select` reported ready), only if it is still waiting on its input.
    #[cfg(test)]
    fn read(&self, ready: &Arc<Loan>, bytes: &mut Vec<u8>) -> ReadOutcome {
        self.read_with_siblings(ready, &[], bytes)
    }
    /// One read for `ready` (which `poll`/`select` reported ready), only if it is still waiting on its input. It may take for ever.
    ///
    /// On macOS, once one waiter reads `0` (EOF) from a named pipe, `select(2)` clears readiness for every remaining
    /// reader on that pipe even though each is still at EOF (#5112). Any sibling waiter in `ready_siblings` (already
    /// reported ready by the OS in the same round) is marked `eof_pending` so it still hears the end on its turn
    /// without blocking if a new writer opens in between.
    fn read_with_siblings(
        &self,
        ready: &Arc<Loan>,
        ready_siblings: &[Arc<Loan>],
        bytes: &mut Vec<u8>,
    ) -> ReadOutcome {
        let (of, most, kept) = {
            let mut now = lock(&self.now);
            let (of, most) = match now.ready_wish(ready) {
                Some((of, most)) => (of, most),
                // If it has been cut since we looked, ask `poll` again.
                None if wrong!(TakesWhatNobodyWants) => (ready.clone(), 1),
                None => return ReadOutcome::Stale,
            };
            now.reading = true;
            let kept = wrong!(AHangingReadHoldsTheMachine)
                .then(|| now.takes(&of))
                .flatten();
            (of, most, kept)
        };
        bytes.resize(most, 0);
        let done = loop {
            match (&*of.file).read(bytes) {
                Err(why) if why.kind() == ErrorKind::Interrupted => {}
                done => break done,
            }
        };
        let some = done.as_ref().map_or(0, |&count| count);
        let some = bytes.get(..some).unwrap_or_default();
        let (room, evicted, unused_file) = {
            let mut now = lock(&self.now);
            now.reading = false;
            // Somebody was faster, and whoever shares it has seen to it that this doesn't hang.
            if (done.as_ref()).is_err_and(|why| why.kind() == ErrorKind::WouldBlock) {
                return ReadOutcome::WouldBlock;
            }
            let room = kept.or_else(|| {
                if !some.is_empty() && !wrong!(TheSecondGetsItFirst) {
                    now.takes_front(of.id())
                } else {
                    now.takes(&of)
                }
            });
            if most > 0
                && matches!(done, Ok(0))
                && of.group.is_pipe
                && !wrong!(PipeEofForgottenForSiblings)
            {
                if let Some(input) = now.inputs.get_mut(&of.id()) {
                    for wish in &mut input.line {
                        if ready_siblings.iter().any(|sib| Arc::ptr_eq(&wish.of, sib)) {
                            wish.eof_pending = true;
                        }
                    }
                }
            } else if !some.is_empty()
                && let Some(input) = now.inputs.get_mut(&of.id())
            {
                for wish in &mut input.line {
                    wish.eof_pending = false;
                }
            }
            let (evicted, unused_file) =
                if room.is_none() && !some.is_empty() && !wrong!(AKillTakesTheInput) {
                    let rest = Rest::from_loan(&of, some.to_vec(), RestState::Unread);
                    now.keep_rest(of.id(), rest, of.file.clone())
                } else {
                    (Vec::new(), None)
                };
            (room, evicted, unused_file)
        };
        drop(evicted);
        drop(unused_file);
        let Some(room) = room else {
            return ReadOutcome::Served;
        };
        let left = match done {
            Ok(_) => {
                let filled = room.fill(some);
                let extra = some.get(filled..).unwrap_or_default();
                let state = if filled > 0 {
                    RestState::PartiallyRead
                } else {
                    RestState::Unread
                };
                (!extra.is_empty() && !wrong!(TheRestIsLost))
                    .then(|| Rest::from_loan(&of, extra.to_vec(), state))
            }
            why => {
                room.answer(went(why));
                None
            }
        };
        self.is_filled(of.id(), left);
        ReadOutcome::Served
    }
    fn is_filled(&self, id: InputId, rest: Option<Rest>) {
        let (filling, evicted, unused_file) = {
            let mut now = lock(&self.now);
            let filling = now
                .inputs
                .get_mut(&id)
                .and_then(|input| input.filling.take());
            let (evicted, unused_file) = match (rest, filling.as_ref()) {
                (Some(rest), Some(filling)) => now.keep_rest(id, rest, filling.of.file.clone()),
                (Some(rest), None) => (vec![rest], None),
                (None, Some(filling)) => {
                    let evicted = if let Some(input) = now.inputs.get_mut(&id)
                        && input.is_dormant()
                        && let Some(rest) = &mut input.rest
                    {
                        if rest.pin.is_none() {
                            rest.pin = Some(filling.of.file.clone());
                        }
                        now.evict_dormant()
                    } else {
                        Vec::new()
                    };
                    (evicted, None)
                }
                (None, None) => (Vec::new(), None),
            };
            if now.inputs.get(&id).is_some_and(Input::is_empty) {
                now.inputs.remove(&id);
            }
            (filling, evicted, unused_file)
        };
        drop(evicted);
        drop(unused_file);
        let closed = filling.and_then(|filling| filling.closed);
        if let Some(reply) = closed {
            reply.send(went(Ok(0)))
        }
    }
    /// Nobody gets anything any more, and the thread ends. False if it's in a read, and then nobody waits for it.
    pub fn end(&self) -> bool {
        let (lines, rests, hangs) = {
            let mut now = lock(&self.now);
            now.over = true;
            let hangs = now.reading && !wrong!(AHangingReadInSilence);
            let mut lines = Vec::new();
            let mut rests = Vec::new();
            for input in now.inputs.values_mut() {
                lines.extend(take(&mut input.line));
                if let Some(rest) = input.rest.take() {
                    rests.push(rest);
                }
            }
            now.inputs.retain(|_, input| input.filling.is_some());
            (lines, rests, hangs)
        };
        drop(rests);
        for one in lines {
            one.room.answer(refused(HostError::Closed))
        }
        self.wake.wake();
        !hangs
    }
    /// The last that the thread does. If it has panicked, somebody may still wait for it.
    pub fn leave(&self) {
        let fillings = {
            let mut now = lock(&self.now);
            now.reading = false;
            let mut fillings = Vec::new();
            for input in now.inputs.values_mut() {
                if let Some(filling) = input.filling.take() {
                    fillings.push(filling);
                }
            }
            now.inputs.retain(|_, input| !input.is_empty());
            fillings
        };
        self.end();
        for filling in fillings {
            if let Some(reply) = filling.closed {
                reply.send(went(Ok(0)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{link::fake::Kernel, reactor::dont_block};
    use std::{
        io::{PipeWriter, Write, pipe},
        os::fd::OwnedFd,
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    };

    const CLOSED: Option<HostError> = Some(HostError::Closed);

    fn lent(tap: &Tap) -> (Arc<Loan>, PipeWriter) {
        let (reader, writer) = pipe().unwrap();
        (tap.lend(File::from(OwnedFd::from(reader))).unwrap(), writer)
    }
    /// A pseudoterminal master from `posix_openpt` and its open slave.
    fn lent_pty(tap: &Tap) -> (Arc<Loan>, File) {
        let (master, slave, _path) = crate::stdio::tests::pty_pair();
        (tap.lend(master).unwrap(), slave)
    }
    /// As another program has it.
    fn again(tap: &Tap, one: &Loan) -> Arc<Loan> {
        tap.lend(one.file.try_clone().unwrap()).unwrap()
    }
    /// What is there now, and nobody has read. Nobody blocks at this pipe any more.
    fn left_in(one: &Loan) -> Vec<u8> {
        dont_block(&*one.file).unwrap();
        let (mut file, mut left) = (&*one.file, Vec::new());
        let why = file.read_to_end(&mut left).expect_err("it isn't closed");
        assert_eq!(why.kind(), ErrorKind::WouldBlock);
        left
    }
    struct Lending {
        kernel: Kernel,
        tap: Arc<Tap>,
        thread: Option<JoinHandle<()>>,
    }
    impl Lending {
        fn new() -> Lending {
            let (tap, mut woken) = Tap::new().unwrap();
            let its = tap.clone();
            let thread = thread::spawn(move || its.run(&mut woken));
            Lending {
                thread: Some(thread),
                ..Lending::without_a_thread(tap)
            }
        }
        fn without_a_thread(tap: Arc<Tap>) -> Lending {
            let (kernel, thread) = (Kernel::new(), None);
            Lending {
                kernel,
                tap,
                thread,
            }
        }
        fn lent(&self) -> (Arc<Loan>, PipeWriter) {
            lent(&self.tap)
        }
        fn lent_pty(&self) -> (Arc<Loan>, File) {
            lent_pty(&self.tap)
        }
        fn again(&self, one: &Loan) -> Arc<Loan> {
            again(&self.tap, one)
        }
        /// A program with a ring of 16 bytes wants some.
        fn recv(&self, slot: u32, of: &Arc<Loan>) {
            self.recv_most(slot, of, 16)
        }
        fn recv_most(&self, slot: u32, of: &Arc<Loan>, most: u32) {
            let room = self.kernel.stream(slot, 16).room(0, most);
            self.tap.recv(of.clone(), room)
        }
        fn hang_up(&self, slot: u32, of: &Arc<Loan>) {
            self.tap.hang_up(of, self.kernel.reply_to(slot))
        }
        fn has(&self, slot: u32, bytes: &[u8]) {
            let heard = self.kernel.hears();
            assert_eq!(heard, (slot, bytes.len() as u64, None));
            let there = self.kernel.stream(slot, 16).holds(0, bytes.len());
            assert_eq!(there, bytes);
        }
        /// The thread has looked at all that was there before this, because it answers this after that.
        fn has_looked(&self) {
            let (other, mut its) = self.lent();
            self.recv(7, &other);
            its.write_all(b"x").unwrap();
            self.has(7, b"x")
        }
        fn ends(mut self) {
            assert!(self.tap.end(), "it hangs in a read");
            let thread = self.thread.take().unwrap();
            thread.join().unwrap()
        }
    }

    /// Two programs read from one place and a third from another. Each gets what is there for it, as soon as there is some, and
    /// whoever asked first is first.
    #[test]
    fn whoever_is_first_gets_it() {
        let lending = Lending::new();
        let ((one, mut writer), (other, mut its)) = (lending.lent(), lending.lent());
        let same = lending.again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        lending.recv(3, &other);
        its.write_all(b"its").unwrap();
        lending.has(3, b"its");
        writer.write_all(b"first").unwrap();
        lending.has(1, b"first");
        writer.write_all(b"second").unwrap();
        lending.has(2, b"second");
        writer.write_all(b"nobody wants").unwrap();
        lending.hang_up(4, &one);
        assert_eq!(lending.kernel.hears(), (4, 0, None));
        let early = lending.kernel.hears_within(Duration::from_millis(50));
        assert_eq!(early, None);
        assert_eq!(left_in(&same), b"nobody wants", "it's left alone");
        drop(writer);
        lending.recv(2, &same);
        lending.has(2, b"");
        lending.ends()
    }
    /// When two programs wait on the same input, the first waiter in line gets the bytes first.
    #[test]
    fn the_second_descriptor_serves_the_first() {
        let (tap, mut woken) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let (one, mut writer) = lending.lent();
        let same = lending.again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        writer.write_all(b"first").unwrap();
        let its = tap.clone();
        let thread = thread::spawn(move || its.run(&mut woken));
        let lending = Lending {
            thread: Some(thread),
            ..lending
        };
        assert_eq!(
            lending.kernel.hears(),
            (1, 5, None),
            "the second in line got it first"
        );
        assert_eq!(lending.kernel.stream(1, 16).holds(0, 5), b"first");
        writer.write_all(b"second").unwrap();
        lending.has(2, b"second");
        lending.ends()
    }
    /// Another input ahead in line isn't touched, and a read takes no more than the first waiter has room for.
    #[test]
    fn the_second_descriptor_skips_another_input_and_fits_the_first() {
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let ((other, _its), (one, mut writer)) = (lending.lent(), lending.lent());
        let same = lending.again(&one);
        lending.recv(1, &other);
        lending.recv_most(2, &one, 4);
        lending.recv(3, &same);
        writer.write_all(b"first_and_more").unwrap();
        assert_eq!(tap.read(&one, &mut Vec::new()), ReadOutcome::Served);
        lending.has(2, b"firs");
        lending.hang_up(4, &same);
        assert_eq!(lending.kernel.hears(), (3, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (4, 0, None));
        assert_eq!(lending.kernel.hears_within(Duration::ZERO), None);
        assert_eq!(
            left_in(&one),
            b"t_and_more",
            "only what the first asked for"
        );
    }
    /// Whichever program in line has given up before `read` looks, what is still waiting gets the bytes once `poll` names it,
    /// and once nobody waits for that input, nothing is read from it.
    #[test]
    fn a_gone_waiter_leaves_its_input_to_whoever_is_next() {
        // The first gives up while the second still waits: stale `read(&one)` asks again, and `read(&same)` serves `same`.
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let (one, mut writer) = lending.lent();
        let same = lending.again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        lending.hang_up(3, &one);
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (3, 0, None));
        writer.write_all(b"for second").unwrap();
        assert_eq!(tap.read(&one, &mut Vec::new()), ReadOutcome::Stale);
        assert_eq!(tap.read(&same, &mut Vec::new()), ReadOutcome::Served);
        lending.has(2, b"for second");

        // The second gives up while the first still waits: `read(&same)` asks again, and `read(&one)` serves `one`.
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let (one, mut writer) = lending.lent();
        let same = lending.again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        lending.hang_up(3, &same);
        assert_eq!(lending.kernel.hears(), (2, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (3, 0, None));
        writer.write_all(b"for first").unwrap();
        assert_eq!(tap.read(&same, &mut Vec::new()), ReadOutcome::Stale);
        assert_eq!(tap.read(&one, &mut Vec::new()), ReadOutcome::Served);
        lending.has(1, b"for first");

        // Both give up while another input stays in line: nobody reads what nobody wants.
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let ((one, mut writer), (other, _its)) = (lending.lent(), lending.lent());
        let same = lending.again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        lending.recv(3, &other);
        lending.hang_up(4, &one);
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (4, 0, None));
        lending.hang_up(5, &same);
        assert_eq!(lending.kernel.hears(), (2, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (5, 0, None));
        writer.write_all(b"nobody wants").unwrap();
        assert_eq!(tap.read(&same, &mut Vec::new()), ReadOutcome::Stale);
        assert_eq!(tap.read(&one, &mut Vec::new()), ReadOutcome::Stale);
        assert_eq!(lending.kernel.hears_within(Duration::ZERO), None);
        assert_eq!(left_in(&one), b"nobody wants", "it's left alone");
    }
    /// When the front waiter of an input gives up while the thread sleeps, the thread switches to polling the next waiter.
    #[test]
    fn a_gone_front_waiter_hands_poll_to_the_next() {
        let lending = Lending::new();
        let (one, mut writer) = lending.lent();
        let same = lending.again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        lending.has_looked();
        lending.hang_up(3, &one);
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (3, 0, None));
        writer.write_all(b"for second").unwrap();
        lending.has(2, b"for second");
        lending.ends()
    }
    /// Separate opens of a regular file keep their own inputs; on Linux, clones of one open share an input when confirmed.
    #[test]
    fn the_same_file_opened_twice_keeps_its_own_place() {
        let path = std::env::temp_dir().join(format!("carrick-tap-twice-{}", std::process::id()));
        drop(std::fs::remove_file(&path));
        let mut created = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        created.write_all(b"0123456789").unwrap();
        drop(created);
        let mut first_file = File::open(&path).unwrap();
        let second_file = File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let mut skipped = [0; 5];
        first_file.read_exact(&mut skipped).unwrap();
        assert_eq!(&skipped, b"01234");

        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let (one, two) = (
            tap.lend(first_file).unwrap(),
            tap.lend(second_file).unwrap(),
        );
        assert_ne!(one.id(), two.id());
        lending.recv_most(1, &one, 5);
        lending.recv_most(2, &two, 5);
        assert_eq!(tap.read(&two, &mut Vec::new()), ReadOutcome::Served);
        lending.has(2, b"01234");
        assert_eq!(tap.read(&one, &mut Vec::new()), ReadOutcome::Served);
        lending.has(1, b"56789");

        #[cfg(target_os = "linux")]
        {
            let two_again = lending.again(&two);
            if same_open_file(&two.file, &two_again.file) {
                assert_eq!(two.id(), two_again.id());
                lending.recv_most(3, &two, 2);
                lending.recv_most(4, &two_again, 3);
                assert_eq!(tap.read(&two, &mut Vec::new()), ReadOutcome::Served);
                lending.has(3, b"56");
                assert_eq!(tap.read(&two_again, &mut Vec::new()), ReadOutcome::Served);
                lending.has(4, b"789");
            }
        }
    }
    /// Dropping the first loan while another loan for the same input is still alive keeps the input's identity for later loans.
    #[test]
    fn a_later_loan_matches_after_the_first_drops() {
        let (tap, _) = Tap::new().unwrap();
        let (first, _writer) = lent(&tap);
        let second = again(&tap, &first);
        let expected = first.id();
        assert_eq!(second.id(), expected);
        drop(first);
        let third = again(&tap, &second);
        assert_eq!(third.id(), expected);

        #[cfg(target_os = "linux")]
        {
            let path =
                std::env::temp_dir().join(format!("carrick-tap-witness-{}", std::process::id()));
            drop(std::fs::remove_file(&path));
            let file = File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            std::fs::remove_file(&path).unwrap();
            let first = tap.lend(file).unwrap();
            let second = again(&tap, &first);
            if same_open_file(&first.file, &second.file) {
                let expected = first.id();
                assert_eq!(second.id(), expected);
                drop(first);
                let third = again(&tap, &second);
                assert_eq!(third.id(), expected);
            }
        }
    }
    /// The write end of a pipe is not the same input as its read end and must not hold up readers on that pipe.
    #[test]
    fn opposite_ends_of_a_pipe_are_not_one() {
        let lending = Lending::new();
        let (reader, writer) = pipe().unwrap();
        let write_loan = lending
            .tap
            .lend(File::from(OwnedFd::from(writer.try_clone().unwrap())))
            .unwrap();
        let read_loan = lending.tap.lend(File::from(OwnedFd::from(reader))).unwrap();
        assert_ne!(write_loan.id(), read_loan.id());
        let mut writer = writer;
        lending.recv(1, &write_loan);
        lending.recv(2, &read_loan);
        writer.write_all(b"hello").unwrap();
        lending.has(2, b"hello");
        lending.ends()
    }
    /// A writer that writes its last bytes and closes, or closes an empty pipe, still answers the first waiter first.
    #[test]
    fn a_closed_writer_still_serves_the_first() {
        let (tap, mut woken) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let (one, mut writer) = lending.lent();
        let same = lending.again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        writer.write_all(b"last").unwrap();
        drop(writer);
        let its = tap.clone();
        let thread = thread::spawn(move || its.run(&mut woken));
        let lending = Lending {
            thread: Some(thread),
            ..lending
        };
        lending.has(1, b"last");
        lending.has(2, b"");
        lending.ends();

        let (tap, mut woken) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let (one, writer) = lending.lent();
        let same = lending.again(&one);
        lending.recv(3, &one);
        lending.recv(4, &same);
        drop(writer);
        let its = tap.clone();
        let thread = thread::spawn(move || its.run(&mut woken));
        let lending = Lending {
            thread: Some(thread),
            ..lending
        };
        lending.has(3, b"");
        lending.has(4, b"");
        lending.ends()
    }
    /// Two terminals opened through `/dev/ptmx` share a device and inode number on Linux, yet are separate inputs. Bytes for the
    /// second must go to the second while the first goes on waiting.
    #[test]
    fn two_terminals_from_ptmx_are_not_one() {
        let mut lending = Lending::new();
        let ((first, mut first_slave), (second, mut second_slave)) =
            (lending.lent_pty(), lending.lent_pty());
        lending.recv(1, &first);
        lending.recv(2, &second);
        second_slave.write_all(b"second").unwrap();
        let Some(heard) = lending.kernel.hears_within(Duration::from_secs(20)) else {
            // Unblock the tap thread if it hung reading from the first terminal, so the test ends cleanly.
            let hung = !lending.tap.end();
            drop(first_slave.write_all(b"x"));
            drop(second_slave.write_all(b"x"));
            drop((first_slave, second_slave));
            if let Some(thread) = lending.thread.take() {
                drop(thread.join());
            }
            panic!("the second terminal hung behind the first (reading={hung})");
        };
        assert_eq!(
            heard,
            (2, 6, None),
            "the second terminal didn't get its bytes"
        );
        assert_eq!(lending.kernel.stream(2, 16).holds(0, 6), b"second");
        lending.has_looked();
        assert_eq!(lending.kernel.hears_within(Duration::ZERO), None);
        first_slave.write_all(b"first").unwrap();
        lending.has(1, b"first");
        lending.ends()
    }
    /// Leftover bytes read for a gone waiter stay away from another descriptor that only shares an inode, such as another
    /// `/dev/ptmx` master or another open of `/dev/null`.
    #[test]
    fn leftover_bytes_dont_cross_shared_inodes() {
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let ((first, _first_slave), (second, _second_slave)) =
            (lending.lent_pty(), lending.lent_pty());
        let (evicted, unused) = lock(&tap.now).keep_rest(
            first.id(),
            Rest::from_loan(&first, b"from first".to_vec(), RestState::Unread),
            first.file.clone(),
        );
        drop((evicted, unused));
        lending.recv(1, &second);
        assert!(
            !tap.gives_the_rest(second.id()),
            "another input with the same inode got its leftover bytes"
        );
        let first_again = lending.again(&first);
        lending.recv(2, &first_again);
        #[cfg(target_os = "linux")]
        let expects_match = same_open_file(&first.file, &first_again.file);
        #[cfg(not(target_os = "linux"))]
        let expects_match = true;
        if expects_match {
            assert!(tap.gives_the_rest(first_again.id()));
            lending.has(2, b"from first");
        }

        let (null_one, null_two) = (
            tap.lend(File::open("/dev/null").unwrap()).unwrap(),
            tap.lend(File::open("/dev/null").unwrap()).unwrap(),
        );
        let (evicted, unused) = lock(&tap.now).keep_rest(
            null_one.id(),
            Rest::from_loan(&null_one, b"from null".to_vec(), RestState::Unread),
            null_one.file.clone(),
        );
        drop((evicted, unused));
        lending.recv(3, &null_two);
        assert!(
            !tap.gives_the_rest(null_two.id()),
            "another input with the same inode got its leftover bytes"
        );
    }
    /// A program has gone while it waited. Whatever comes after that isn't ours to take.
    #[test]
    fn a_wait_can_be_cut() {
        let lending = Lending::new();
        let (file, mut writer) = lending.lent();
        lending.recv(1, &file);
        // Time enough for the thread to sleep. The answer is the same if it doesn't yet.
        assert_eq!(lending.kernel.hears_within(Duration::from_millis(50)), None);
        lending.hang_up(2, &file);
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (2, 0, None));
        writer.write_all(b"for somebody else").unwrap();
        lending.has_looked();
        assert_eq!(left_in(&file), b"for somebody else", "it's left alone");
        lending.ends()
    }
    /// A thread that is in a read, and nothing comes.
    fn hangs(tap: &Arc<Tap>, file: &Arc<Loan>) -> JoinHandle<()> {
        let (its, of) = (tap.clone(), file.clone());
        let hangs = thread::spawn(move || {
            let _ = its.read(&of, &mut Vec::new());
        });
        let since = Instant::now();
        while !lock(&tap.now).reading {
            assert!(since.elapsed() < Duration::from_secs(20), "it never reads");
            thread::yield_now()
        }
        hangs
    }
    /// The machine is over, and nobody waits for the thread. Whoever has stopped the machine hears of it.
    #[test]
    fn a_read_that_hangs_is_no_secret() {
        let (tap, _) = Tap::new().unwrap();
        let (file, mut writer) = lent(&tap);
        let lending = Lending::without_a_thread(tap.clone());
        lending.recv(1, &file);
        let hangs = hangs(&tap, &file);
        assert!(!tap.end(), "nobody hears that it hangs");
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        writer.write_all(b"late").unwrap();
        hangs.join().unwrap();
        assert!(tap.end(), "it doesn't hang any more")
    }
    /// `poll` has seen something, somebody else has taken it, and the read hangs. The kernel hears of the end all the same, and
    /// nobody keeps its memory. What comes at last is for the next program that reads the same.
    #[test]
    fn a_read_that_hangs_can_be_cut() {
        let (tap, _) = Tap::new().unwrap();
        let (file, mut writer) = lent(&tap);
        let lending = Lending::without_a_thread(tap.clone());
        lending.recv(1, &file);
        let hangs = hangs(&tap, &file);
        lending.hang_up(2, &file);
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (2, 0, None));
        let ram = lending.kernel.ram();
        drop(lending);
        assert!(ram.upgrade().is_none(), "guest memory is still there");

        writer.write_all(b"more than one read").unwrap();
        hangs.join().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let ((other, _), same) = (lending.lent(), lending.again(&file));
        for (slot, of) in [(1, &other), (2, &same)] {
            lending.recv(slot, of);
            assert_eq!(
                tap.gives_the_rest(of.id()),
                slot == 2,
                "whose bytes they are"
            )
        }
        lending.has(2, b"more than one re");
        assert!(!tap.gives_the_rest(same.id()), "nobody has asked again");
        assert_eq!(left_in(&file), b"ad");
    }
    /// The next program has less room than there is. So it asks again.
    #[test]
    fn the_rest_comes_in_pieces() {
        let lending = Lending::new();
        let (file, mut writer) = lending.lent();
        let bytes = b"read for a program that has gone".to_vec();
        let of = lending.again(&file);
        let (evicted, unused) = lock(&lending.tap.now).keep_rest(
            of.id(),
            Rest::from_loan(&of, bytes, RestState::Unread),
            of.file.clone(),
        );
        drop((evicted, unused));
        writer.write_all(b"new").unwrap();
        for some in [&b"read for a progr"[..], b"am that has gone", b"new"] {
            lending.recv(1, &file);
            lending.has(1, some)
        }
        lending.ends()
    }
    /// Two different inputs each have a hanging read cut, leaving leftover bytes behind. Each next program gets its own
    /// input's leftover bytes once and in order, before any new bytes from that input.
    #[test]
    fn two_inputs_each_keep_their_own_rest() {
        let (tap, mut woken) = Tap::new().unwrap();
        let (first, mut first_writer) = lent(&tap);
        let (second, mut second_writer) = lent(&tap);
        {
            let cut = Lending::without_a_thread(tap.clone());
            cut.recv_most(1, &first, 32);
            let hangs_first = hangs(&tap, &first);
            cut.hang_up(2, &first);
            assert_eq!(cut.kernel.hears(), (1, 0, CLOSED));
            assert_eq!(cut.kernel.hears(), (2, 0, None));
            first_writer
                .write_all(b"first-part-1|first-part-2")
                .unwrap();
            hangs_first.join().unwrap();

            cut.recv_most(3, &second, 32);
            let hangs_second = hangs(&tap, &second);
            cut.hang_up(4, &second);
            assert_eq!(cut.kernel.hears(), (3, 0, CLOSED));
            assert_eq!(cut.kernel.hears(), (4, 0, None));
            second_writer
                .write_all(b"second-part-1|second-part-2")
                .unwrap();
            hangs_second.join().unwrap();
        }

        let its = tap.clone();
        let thread = thread::spawn(move || its.run(&mut woken));
        let lending = Lending {
            thread: Some(thread),
            ..Lending::without_a_thread(tap)
        };
        first_writer.write_all(b"first-fresh").unwrap();
        second_writer.write_all(b"second-fresh").unwrap();

        let (first_next, second_next) = (lending.again(&first), lending.again(&second));
        let expect = |slot: u32, of: &Arc<Loan>, bytes: &[u8]| {
            lending.recv(slot, of);
            let heard = lending.kernel.hears();
            assert_eq!(
                heard,
                (slot, bytes.len() as u64, None),
                "each input keeps its own leftover bytes"
            );
            let there = lending.kernel.stream(slot, 16).holds(0, bytes.len());
            assert_eq!(there, bytes, "each input keeps its own leftover bytes");
        };
        expect(1, &first_next, b"first-part-1|fir");
        expect(2, &second_next, b"second-part-1|se");
        expect(1, &first_next, b"st-part-2");
        expect(2, &second_next, b"cond-part-2");
        let (first_third, second_third) = (lending.again(&first), lending.again(&second));
        expect(3, &first_third, b"first-fresh");
        expect(4, &second_third, b"second-fresh");
        lending.ends()
    }
    /// Choosing which waiting program gets bytes next makes no host call that depends on how many wait.
    #[test]
    fn choosing_who_is_next_makes_no_host_call() {
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let mut _kernels = Vec::new();
        let mut _others = Vec::new();
        for _ in 0..16 {
            let extra = Kernel::new();
            let (other, writer) = lending.lent();
            tap.recv(other.clone(), extra.stream(1, 16).room(0, 16));
            _kernels.push(extra);
            _others.push((other, writer));
        }
        let (one, mut writer) = lending.lent();
        lending.recv(1, &one);
        for _ in 0..8 {
            let extra = Kernel::new();
            let clone = lending.again(&one);
            tap.recv(clone.clone(), extra.stream(1, 16).room(0, 16));
            _kernels.push(extra);
        }
        writer.write_all(b"first").unwrap();
        let (served, calls) = crate::stdio::count_host_calls(|| tap.read(&one, &mut Vec::new()));
        assert_eq!(served, ReadOutcome::Served);
        lending.has(1, b"first");
        assert_eq!(
            calls, 0,
            "choosing who is next asked the host for waiting descriptors"
        );

        let (evicted, unused) = lock(&tap.now).keep_rest(
            one.id(),
            Rest::from_loan(&one, b"leftover".to_vec(), RestState::Unread),
            one.file.clone(),
        );
        drop((evicted, unused));
        let (gave, rest_calls) = crate::stdio::count_host_calls(|| tap.gives_the_rest(one.id()));
        assert!(gave);
        assert_eq!(
            rest_calls, 0,
            "choosing who is next asked the host for waiting descriptors"
        );
    }
    /// The kernel closes an input while its last bytes are being copied. It hears of the bytes first.
    #[test]
    fn a_close_comes_after_the_bytes() {
        let (tap, _) = Tap::new().unwrap();
        let (file, _writer) = lent(&tap);
        let lending = Lending::without_a_thread(tap.clone());
        lending.recv(1, &file);
        let room = lock(&tap.now).takes(&file).unwrap();
        lending.hang_up(2, &file);
        assert_eq!(lending.kernel.hears_within(Duration::ZERO), None);
        room.fill(b"last");
        tap.is_filled(file.id(), None);
        lending.has(1, b"last");
        assert_eq!(lending.kernel.hears(), (2, 0, None));
    }
    /// The program has got its bytes and asks for more, and then it's killed. All that is faster than the thread, which hasn't
    /// got back yet from handing over the first ones.
    #[test]
    fn a_close_cuts_whoever_asked_again() {
        let (tap, _) = Tap::new().unwrap();
        let (file, _writer) = lent(&tap);
        let lending = Lending::without_a_thread(tap.clone());
        lending.recv(1, &file);
        let room = lock(&tap.now).takes(&file).unwrap();
        room.fill(b"some");
        lending.has(1, b"some");
        lending.recv(2, &file);
        lending.hang_up(3, &file);
        let next = lending.kernel.hears_within(Duration::ZERO);
        assert_eq!(next, Some((2, 0, CLOSED)), "nobody answers the second one");
        tap.is_filled(file.id(), None);
        assert_eq!(lending.kernel.hears(), (3, 0, None));
    }
    /// The board lets only one into the line for each input. If there are two all the same, a `Close` answers both.
    #[test]
    fn a_close_cuts_all_that_wait() {
        let lending = Lending::new();
        let (file, mut writer) = lending.lent();
        lending.recv(1, &file);
        lending.recv(2, &file);
        lending.hang_up(3, &file);
        for slot in [1, 2] {
            assert_eq!(lending.kernel.hears(), (slot, 0, CLOSED));
        }
        assert_eq!(lending.kernel.hears(), (3, 0, None));
        writer.write_all(b"for somebody else").unwrap();
        lending.has_looked();
        assert_eq!(left_in(&file), b"for somebody else", "it's left alone");
        lending.ends()
    }
    /// The thread panics, or the machine is given up. Nobody waits for it any more, and the end isn't what they hear.
    #[test]
    fn whoever_waits_hears_that_it_is_over() {
        let lending = Lending::new();
        let (file, _writer) = lending.lent();
        lending.recv(1, &file);
        let tap = lending.tap.clone();
        tap.leave();
        lending.recv(2, &file);
        for slot in [1, 2] {
            assert_eq!(lending.kernel.hears(), (slot, 0, CLOSED));
        }
        lending.ends()
    }
    /// Whoever shares it has made it so, and still has it so after that.
    #[test]
    fn a_lent_pipe_that_never_blocks() {
        let lending = Lending::new();
        let (file, mut writer) = lending.lent();
        dont_block(&*file.file).unwrap();
        lending.recv(1, &file);
        // Somebody else was faster.
        assert_eq!(
            lending.tap.read(&file, &mut Vec::new()),
            ReadOutcome::WouldBlock
        );
        assert_eq!(lending.kernel.hears_within(Duration::ZERO), None);
        writer.write_all(b"late").unwrap();
        lending.has(1, b"late");
        lending.ends()
    }
    /// It isn't the end, or half of something would look like all of it.
    #[test]
    fn a_file_that_gives_nothing() {
        let lending = Lending::new();
        let folder = lending
            .tap
            .lend(File::open(std::env::temp_dir()).unwrap())
            .unwrap();
        lending.recv(1, &folder);
        let failed = Some(HostError::Failed);
        assert_eq!(lending.kernel.hears(), (1, 0, failed));
        lending.ends()
    }
    /// Each round begins behind the input that was served last, so an earlier input cannot starve a later one.
    #[test]
    fn inputs_take_fair_turns() {
        let (tap, mut woken) = Tap::new().unwrap();
        let (a1, mut a_writer) = lent(&tap);
        let (b1, mut b_writer) = lent(&tap);
        let a2 = again(&tap, &a1);
        let a3 = again(&tap, &a1);
        let lending = Lending::without_a_thread(tap.clone());
        // Queue A, B, A, A with bytes ready on both inputs before the tap thread starts.
        lending.recv_most(1, &a1, 2);
        lending.recv_most(2, &b1, 2);
        lending.recv_most(3, &a2, 2);
        lending.recv_most(4, &a3, 2);
        a_writer.write_all(b"a1a2a3").unwrap();
        b_writer.write_all(b"b1").unwrap();

        let its = tap.clone();
        let thread = thread::spawn(move || its.run(&mut woken));
        let lending = Lending {
            thread: Some(thread),
            ..lending
        };
        let mut order = Vec::new();
        for _ in 0..4 {
            let (slot, len, err) = lending.kernel.hears();
            assert_eq!((len, err), (2, None));
            order.push(slot);
        }
        assert_eq!(
            order,
            [1, 2, 3, 4],
            "the first input took every turn before the second"
        );
        lending.ends()
    }
    /// Stopping many programs during hanging reads drops unmatchable descriptors immediately and bounds matchable ones.
    #[test]
    fn stopped_programs_bound_kept_descriptors() {
        // More than are kept, and fewer than the 256 files that a program on a Mac may open.
        const STOPPED: usize = 2 * MOST_KEPT_RESTS + 8;

        let count_open = |writers: &mut [PipeWriter]| -> usize {
            writers
                .iter_mut()
                .filter(|writer| match (&**writer).write(b"z") {
                    Ok(_) => true,
                    Err(why) if why.kind() == ErrorKind::WouldBlock => true,
                    Err(why) if why.kind() == ErrorKind::BrokenPipe => false,
                    Err(why) => panic!("unexpected pipe write error: {why}"),
                })
                .count()
        };

        // 1. Unmatchable (`InputPlace::Unique`) inputs: none stays open once its read returns.
        let (tap, _) = Tap::new().unwrap();
        let mut unique_writers = Vec::with_capacity(STOPPED);
        for _ in 0..STOPPED {
            let (reader, mut writer) = pipe().unwrap();
            dont_block(&writer).unwrap();
            let loan = tap
                .lend_placed(File::from(OwnedFd::from(reader)), InputPlace::Unique)
                .unwrap();
            let lending = Lending::without_a_thread(tap.clone());
            lending.recv(1, &loan);
            let reading = hangs(&tap, &loan);
            lending.hang_up(2, &loan);
            assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
            assert_eq!(lending.kernel.hears(), (2, 0, None));
            drop(loan);
            writer.write_all(b"lost").unwrap();
            reading.join().unwrap();
            unique_writers.push(writer);
        }
        assert_eq!(
            count_open(&mut unique_writers),
            0,
            "unmatchable inputs kept descriptors open after their read returned"
        );
        drop(unique_writers);

        // 2. Matchable pipes: only the newest `MOST_KEPT_RESTS` stay open while the machine lives, and `end` drops them.
        let (tap, _) = Tap::new().unwrap();
        let mut matchable_writers = Vec::with_capacity(STOPPED);
        for _ in 0..STOPPED {
            let (reader, mut writer) = pipe().unwrap();
            dont_block(&writer).unwrap();
            let loan = tap.lend(File::from(OwnedFd::from(reader))).unwrap();
            let lending = Lending::without_a_thread(tap.clone());
            lending.recv(1, &loan);
            let reading = hangs(&tap, &loan);
            lending.hang_up(2, &loan);
            assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
            assert_eq!(lending.kernel.hears(), (2, 0, None));
            drop(loan);
            writer.write_all(b"kept").unwrap();
            reading.join().unwrap();
            matchable_writers.push(writer);
        }
        let evicted_count = STOPPED - MOST_KEPT_RESTS;
        assert_eq!(
            count_open(&mut matchable_writers[..evicted_count]),
            0,
            "evicted matchable inputs still held descriptors open"
        );
        assert_eq!(
            count_open(&mut matchable_writers[evicted_count..]),
            MOST_KEPT_RESTS,
            "expected the newest {MOST_KEPT_RESTS} matchable inputs to stay open"
        );
        assert!(tap.end());
        assert_eq!(
            count_open(&mut matchable_writers),
            0,
            "tap.end() left kept descriptors open"
        );
    }
    /// If the front waiter changes between `poll` and `read`, `read` returns without touching the next descriptor.
    #[test]
    fn read_asks_again_when_first_in_line_changed() {
        // 1. Even with bytes present, `read(&one)` does not read from `same` once `one` is gone.
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let (one, mut writer) = lending.lent();
        let same = lending.again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        lending.hang_up(3, &one);
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (3, 0, None));
        writer.write_all(b"untouched").unwrap();
        assert_eq!(tap.read(&one, &mut Vec::new()), ReadOutcome::Stale);
        assert_eq!(
            lending.kernel.hears_within(Duration::ZERO),
            None,
            "read used a descriptor that poll did not name"
        );
        assert_eq!(tap.read(&same, &mut Vec::new()), ReadOutcome::Served);
        lending.has(2, b"untouched");

        // 2. With an empty blocking pipe, `read(&one)` returns immediately instead of hanging on `same`.
        let (tap, _) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let (one, mut writer) = lending.lent();
        let same = lending.again(&one);
        lending.recv(1, &one);
        lending.recv(2, &same);
        lending.hang_up(3, &one);
        assert_eq!(lending.kernel.hears(), (1, 0, CLOSED));
        assert_eq!(lending.kernel.hears(), (3, 0, None));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let (its, stale) = (tap.clone(), one.clone());
        let reader = thread::spawn(move || {
            let served = its.read(&stale, &mut Vec::new());
            let _ = done_tx.send(served);
        });
        let Ok(served) = done_rx.recv_timeout(Duration::from_secs(20)) else {
            let _ = writer.write_all(b"unblock");
            let _ = reader.join();
            panic!("read hung on a descriptor that poll did not name");
        };
        assert_eq!(served, ReadOutcome::Stale);
        reader.join().unwrap();
        writer.write_all(b"for second").unwrap();
        assert_eq!(tap.read(&same, &mut Vec::new()), ReadOutcome::Served);
        lending.has(2, b"for second");
    }
    /// Removes a temporary FIFO on drop so failed runs leave nothing behind.
    struct TempFifo(std::path::PathBuf);
    impl TempFifo {
        fn new(tag: &str) -> TempFifo {
            use std::{ffi::CString, os::unix::ffi::OsStrExt};
            let path =
                std::env::temp_dir().join(format!("carrick-tap-{tag}-{}", std::process::id()));
            drop(std::fs::remove_file(&path));
            let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: `c_path` is NUL-terminated and creates a temporary FIFO for this test.
            let rc = unsafe { libc::mkfifo(c_path.as_ptr(), libc::S_IRUSR | libc::S_IWUSR) };
            assert_eq!(rc, 0, "mkfifo: {}", io::Error::last_os_error());
            TempFifo(path)
        }
    }
    impl Drop for TempFifo {
        fn drop(&mut self) {
            drop(std::fs::remove_file(&self.0));
        }
    }
    /// Clears `O_NONBLOCK` on an open descriptor so tests can cover blocking FIFO readers too.
    fn clear_nonblock(file: &File) {
        let fd = file.as_raw_fd();
        // SAFETY: `F_GETFL` and `F_SETFL` operate on an open descriptor owned by this test.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            assert!(flags >= 0, "F_GETFL: {}", io::Error::last_os_error());
            assert_eq!(
                libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK),
                0,
                "F_SETFL: {}",
                io::Error::last_os_error()
            );
        }
    }
    /// When the last writer of a named pipe leaves and a later `O_NONBLOCK` open asks first,
    /// earlier readers still hear the end at once without waiting for the later open or a timer.
    #[test]
    fn a_named_pipes_end_reaches_earlier_waiters_behind_a_later_open() {
        use std::os::unix::fs::OpenOptionsExt;

        let fifo = TempFifo::new("fifo-eof");
        let open_ro = |path: &std::path::Path| {
            File::options()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
                .unwrap()
        };
        let r1_a = open_ro(&fifo.0);
        let r1_b = open_ro(&fifo.0);
        let w1 = File::options()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo.0)
            .unwrap();
        // Cover both a blocking earlier reader (`r1_a`) and a non-blocking earlier reader (`r1_b`).
        clear_nonblock(&r1_a);
        drop(w1);
        let r2 = open_ro(&fifo.0);

        assert!(
            crate::reactor::is_readable_now(r1_a.as_raw_fd()),
            "r1_a must see a named pipe's end"
        );
        assert!(
            crate::reactor::is_readable_now(r1_b.as_raw_fd()),
            "r1_b must see a named pipe's end"
        );
        let r2_ready = crate::reactor::is_readable_now(r2.as_raw_fd());

        let (tap, mut woken) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let loan_r2 = tap.lend(r2).unwrap();
        let loan_r1a = tap.lend(r1_a).unwrap();
        let loan_r1b = tap.lend(r1_b).unwrap();
        assert_eq!(loan_r2.id(), loan_r1a.id());
        assert_eq!(loan_r1a.id(), loan_r1b.id());
        let (other, mut other_writer) = lending.lent();
        assert!(loan_r2.id() < other.id());

        // Queue the later open first, then the two earlier opens, and a ready sentinel on a later InputId.
        lending.recv(1, &loan_r2);
        lending.recv(2, &loan_r1a);
        lending.recv(3, &loan_r1b);
        lending.recv(4, &other);
        other_writer.write_all(b"x").unwrap();

        let its = tap.clone();
        let thread = thread::spawn(move || its.run(&mut woken));
        let lending = Lending {
            thread: Some(thread),
            ..lending
        };

        if !r2_ready {
            // Linux: `r2` is not ready in `poll`, while `r1_a` and `r1_b` have `POLLHUP`.
            // `r1_a` must hear EOF before the lower-priority sentinel `other` on `InputId(2)`.
            assert_eq!(
                lending.kernel.hears(),
                (2, 0, None),
                "an earlier reader of a named pipe missed its end"
            );
            lending.has(4, b"x");
            assert_eq!(
                lending.kernel.hears(),
                (3, 0, None),
                "an earlier reader of a named pipe missed its end"
            );
            // A subsequent writer still delivers to `r2`, and closing it gives `r2` its own EOF.
            let mut w2 = File::options()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo.0)
                .unwrap();
            w2.write_all(b"later").unwrap();
            lending.has(1, b"later");
            drop(w2);
            lending.recv(1, &loan_r2);
            assert_eq!(lending.kernel.hears(), (1, 0, None));
        } else {
            // Platforms where the later open also reports EOF immediately: all three hear EOF in order.
            assert_eq!(
                lending.kernel.hears(),
                (1, 0, None),
                "an earlier reader of a named pipe missed its end"
            );
            lending.has(4, b"x");
            assert_eq!(
                lending.kernel.hears(),
                (2, 0, None),
                "an earlier reader of a named pipe missed its end"
            );
            assert_eq!(
                lending.kernel.hears(),
                (3, 0, None),
                "an earlier reader of a named pipe missed its end"
            );
        }
        lending.ends();
    }
    /// `poll` is asked about whoever waits behind the first one too, whatever a host says of a named pipe.
    #[test]
    fn whoever_waits_behind_is_asked_about_too() {
        let (check_tap, mut check_woken) = Tap::new().unwrap();
        let check = Lending::without_a_thread(check_tap.clone());
        let (front, writer) = check.lent();
        let behind = check.again(&front);
        drop(writer);
        check.recv(1, &front);
        check.recv(2, &behind);
        let behind_fd = behind.file.as_raw_fd();
        let its = check_tap.clone();
        let abort = check_tap.clone();
        let check_thread = thread::spawn(move || {
            its.run_with(&mut check_woken, move |fds, _| {
                if fds.contains(&behind_fd) {
                    fds.iter().map(|&fd| fd == behind_fd).collect()
                } else {
                    abort.end();
                    vec![false; fds.len()]
                }
            })
        });
        let check = Lending {
            thread: Some(check_thread),
            ..check
        };
        assert_eq!(
            check.kernel.hears(),
            (2, 0, None),
            "an earlier reader of a named pipe missed its end"
        );
        check.ends();
    }
    /// Inputs that still have a live/waiting program keep their leftover bytes past 16, dormant inputs stay
    /// bounded at 16, and a dormant input that a stopped program had begun to read is the last to lose its bytes.
    #[test]
    fn active_inputs_keep_their_leftover_bytes_past_sixteen() {
        let cut_hanging =
            |tap: &Arc<Tap>, loan: &Arc<Loan>, writer: &mut PipeWriter, data: &[u8]| {
                let cut = Lending::without_a_thread(tap.clone());
                cut.recv_most(1, loan, data.len() as u32);
                let reading = hangs(tap, loan);
                cut.hang_up(2, loan);
                assert_eq!(cut.kernel.hears(), (1, 0, CLOSED));
                assert_eq!(cut.kernel.hears(), (2, 0, None));
                writer.write_all(data).unwrap();
                reading.join().unwrap();
            };

        // 1. Exact #5088 scenario: 16 dormant inputs, oldest gets a waiting program before a 17th cut finishes.
        {
            let (tap, mut woken) = Tap::new().unwrap();
            let (first, mut first_writer) = lent(&tap);
            cut_hanging(&tap, &first, &mut first_writer, b"left-00");
            let mut others = Vec::new();
            for i in 1..MOST_KEPT_RESTS {
                let (loan, mut writer) = lent(&tap);
                cut_hanging(&tap, &loan, &mut writer, format!("left-{i:02}").as_bytes());
                drop(loan);
                others.push(writer);
            }
            let lending = Lending::without_a_thread(tap.clone());
            let waiter = lending.again(&first);
            drop(first);
            lending.recv(1, &waiter);
            first_writer.write_all(b"fresh").unwrap();

            let (seventeenth, mut seventeenth_writer) = lent(&tap);
            cut_hanging(&tap, &seventeenth, &mut seventeenth_writer, b"left-16");
            drop(seventeenth);

            let its = tap.clone();
            let thread = thread::spawn(move || its.run(&mut woken));
            let lending = Lending {
                thread: Some(thread),
                ..lending
            };
            let heard = lending.kernel.hears();
            assert_eq!(heard, (1, 7, None), "a live input lost its leftover bytes");
            assert_eq!(
                lending.kernel.stream(1, 16).holds(0, 7),
                b"left-00",
                "a live input lost its leftover bytes"
            );
            lending.recv(1, &waiter);
            lending.has(1, b"fresh");
            lending.ends();
            drop((others, seventeenth_writer));
        }

        // 2. 20 inputs all live simultaneously: all 20 keep their leftover bytes, then trim to 16 once dormant.
        {
            const MANY: usize = MOST_KEPT_RESTS + 4;
            let (tap, mut woken) = Tap::new().unwrap();
            let mut live = Vec::with_capacity(MANY);
            let mut writers = Vec::with_capacity(MANY);
            for i in 0..MANY {
                let (cut_loan, mut writer) = lent(&tap);
                let live_loan = again(&tap, &cut_loan);
                cut_hanging(
                    &tap,
                    &cut_loan,
                    &mut writer,
                    format!("left-{i:02}").as_bytes(),
                );
                drop(cut_loan);
                writer.write_all(b"fresh").unwrap();
                live.push(live_loan);
                writers.push(writer);
            }
            let its = tap.clone();
            let thread = thread::spawn(move || its.run(&mut woken));
            let lending = Lending {
                thread: Some(thread),
                ..Lending::without_a_thread(tap)
            };
            for (i, loan) in live.iter().enumerate() {
                let expected = format!("left-{i:02}");
                lending.recv(1, loan);
                let heard = lending.kernel.hears();
                assert_eq!(
                    heard,
                    (1, expected.len() as u64, None),
                    "a live input lost its leftover bytes"
                );
                assert_eq!(
                    lending.kernel.stream(1, 16).holds(0, expected.len()),
                    expected.as_bytes(),
                    "a live input lost its leftover bytes"
                );
                lending.recv(1, loan);
                lending.has(1, b"fresh");
            }
            lending.ends();
            drop(writers);
        }

        // 3. When 20 live inputs with leftover bytes all end without reading, dormant descriptors trim to 16.
        {
            const MANY: usize = MOST_KEPT_RESTS + 4;
            let (tap, _) = Tap::new().unwrap();
            let mut live = Vec::with_capacity(MANY);
            let mut writers = Vec::with_capacity(MANY);
            for i in 0..MANY {
                let (cut_loan, mut writer) = lent(&tap);
                dont_block(&writer).unwrap();
                let live_loan = again(&tap, &cut_loan);
                cut_hanging(
                    &tap,
                    &cut_loan,
                    &mut writer,
                    format!("left-{i:02}").as_bytes(),
                );
                drop(cut_loan);
                live.push(live_loan);
                writers.push(writer);
            }
            for loan in live {
                let lending = Lending::without_a_thread(tap.clone());
                lending.hang_up(1, &loan);
                assert_eq!(lending.kernel.hears(), (1, 0, None));
                drop(loan);
            }
            let open = writers
                .iter_mut()
                .filter(|writer| match (&**writer).write(b"z") {
                    Ok(_) => true,
                    Err(why) if why.kind() == ErrorKind::WouldBlock => true,
                    Err(why) if why.kind() == ErrorKind::BrokenPipe => false,
                    Err(why) => panic!("unexpected pipe write error: {why}"),
                })
                .count();
            assert_eq!(
                open, MOST_KEPT_RESTS,
                "dormant inputs were not bounded after live loans ended"
            );
            assert!(tap.end());
        }

        // 4. A dormant input that a stopped program had begun to read is the last dormant input to lose its bytes.
        {
            let (tap, mut woken) = Tap::new().unwrap();
            let (first, mut first_writer) = lent(&tap);
            let embedder_fd = first.file.try_clone().unwrap();
            cut_hanging(
                &tap,
                &first,
                &mut first_writer,
                b"part-one-16bytes|part-two-16byte",
            );
            let partial = again(&tap, &first);
            drop(first);

            let its = tap.clone();
            let thread = thread::spawn(move || its.run(&mut woken));
            let lending = Lending {
                thread: Some(thread),
                ..Lending::without_a_thread(tap.clone())
            };
            // `partial` reads only the first 16 bytes, then stops, making the input dormant with `|part-two-16byte`.
            lending.recv_most(1, &partial, 16);
            lending.has(1, b"part-one-16bytes");
            lending.hang_up(2, &partial);
            assert_eq!(lending.kernel.hears(), (2, 0, None));
            drop(partial);
            first_writer.write_all(b"fresh").unwrap();

            // 16 newer untouched dormant inputs arrive: untouched ones must be evicted before the partially-read one.
            let mut untouched_writers = Vec::new();
            for i in 0..MOST_KEPT_RESTS {
                let (loan, mut writer) = lent(&tap);
                cut_hanging(&tap, &loan, &mut writer, format!("idle-{i:02}").as_bytes());
                drop(loan);
                untouched_writers.push(writer);
            }

            let next = tap.lend(embedder_fd).unwrap();
            lending.recv(3, &next);
            let heard = lending.kernel.hears();
            assert_eq!(
                heard,
                (3, 16, None),
                "a partially read input lost its leftover bytes before an untouched one"
            );
            assert_eq!(
                lending.kernel.stream(3, 16).holds(0, 16),
                b"|part-two-16byte",
                "a partially read input lost its leftover bytes before an untouched one"
            );
            lending.recv(3, &next);
            lending.has(3, b"fresh");
            lending.ends();
            drop(untouched_writers);
        }
    }
    /// A read that finds nothing (`WouldBlock`) advances the turn so another ready input is not starved.
    #[test]
    fn a_wouldblock_read_moves_the_turn_on() {
        let (tap, mut woken) = Tap::new().unwrap();
        let lending = Lending::without_a_thread(tap.clone());
        let (a, mut a_writer) = lending.lent();
        let (b, mut b_writer) = lending.lent();
        assert!(a.id() < b.id());
        dont_block(&*a.file).unwrap();
        b_writer.write_all(b"second").unwrap();
        lending.recv(1, &a);
        lending.recv(2, &b);

        let a_fd = a.file.as_raw_fd();
        let b_fd = b.file.as_raw_fd();
        let its = tap.clone();
        let abort = tap.clone();
        let thread = thread::spawn(move || {
            let mut both_rounds = 0usize;
            its.run_with(&mut woken, move |fds, patience| {
                let has_a = fds.contains(&a_fd);
                let has_b = fds.contains(&b_fd);
                if has_a && has_b {
                    if both_rounds >= 2 {
                        abort.end();
                        return vec![false; fds.len()];
                    }
                    both_rounds += 1;
                    return fds.iter().map(|&fd| fd == a_fd || fd == b_fd).collect();
                }
                match patience {
                    Patience::Wait => until_ready([], fds.iter().copied()),
                    Patience::Now => try_ready([], fds.iter().copied()),
                }
            })
        });
        let lending = Lending {
            thread: Some(thread),
            ..lending
        };

        let heard = lending.kernel.hears();
        assert_eq!(
            heard,
            (2, 6, None),
            "WouldBlock kept the turn and starved the next input"
        );
        assert_eq!(lending.kernel.stream(2, 16).holds(0, 6), b"second");
        a_writer.write_all(b"first").unwrap();
        lending.has(1, b"first");
        lending.ends();
    }
    /// `Tap` hears the end of a named pipe both when the writer left before the read and when it leaves while waiting.
    #[test]
    fn a_named_pipes_end_is_heard_before_and_during_a_read() {
        use std::os::unix::fs::OpenOptionsExt;
        const WAIT: Duration = Duration::from_secs(3);

        for nonblock in [false, true] {
            // Writer wrote bytes and closed before Tap::recv.
            {
                let fifo = TempFifo::new(if nonblock {
                    "eof-before-nb"
                } else {
                    "eof-before-blk"
                });
                let reader = File::options()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&fifo.0)
                    .unwrap();
                let mut writer = File::options()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&fifo.0)
                    .unwrap();
                writer.write_all(b"hi").unwrap();
                drop(writer);
                if !nonblock {
                    clear_nonblock(&reader);
                }

                let lending = Lending::new();
                let loan = lending.tap.lend(reader).unwrap();
                lending.recv(1, &loan);
                assert_eq!(lending.kernel.hears_within(WAIT), Some((1, 2, None)));
                assert_eq!(lending.kernel.stream(1, 16).holds(0, 2), b"hi");
                lending.recv(2, &loan);
                let eof = lending.kernel.hears_within(WAIT);
                lending.ends();
                assert_eq!(
                    eof,
                    Some((2, 0, None)),
                    "Tap didn't hear a named pipe's end that came before the read (nonblock={nonblock})"
                );
            }

            // Writer closes after the Loan is already lent to an idle Tap while nobody is asking.
            {
                let fifo = TempFifo::new(if nonblock {
                    "eof-idle-nb"
                } else {
                    "eof-idle-blk"
                });
                let reader = File::options()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&fifo.0)
                    .unwrap();
                let writer = File::options()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&fifo.0)
                    .unwrap();
                if !nonblock {
                    clear_nonblock(&reader);
                }

                let lending = Lending::new();
                let loan = lending.tap.lend(reader).unwrap();
                // Ensure Tap's loop is running and idle with `loan` lent and no waiter for it.
                lending.has_looked();
                drop(writer);
                lending.recv(1, &loan);
                let eof = lending.kernel.hears_within(WAIT);
                lending.ends();
                assert_eq!(
                    eof,
                    Some((1, 0, None)),
                    "Tap didn't hear a named pipe's end that came while nobody was asking (nonblock={nonblock})"
                );
            }

            // Writer closes while Tap::recv is waiting.
            {
                let fifo = TempFifo::new(if nonblock {
                    "eof-during-nb"
                } else {
                    "eof-during-blk"
                });
                let reader = File::options()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&fifo.0)
                    .unwrap();
                let writer = File::options()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&fifo.0)
                    .unwrap();
                if !nonblock {
                    clear_nonblock(&reader);
                }

                let lending = Lending::new();
                let loan = lending.tap.lend(reader).unwrap();
                lending.recv(1, &loan);
                assert_eq!(
                    lending.kernel.hears_within(Duration::from_millis(50)),
                    None,
                    "Tap answered before the named pipe's writer closed"
                );
                drop(writer);
                let eof = lending.kernel.hears_within(WAIT);
                lending.ends();
                assert_eq!(
                    eof,
                    Some((1, 0, None)),
                    "Tap didn't hear a named pipe's end that came while waiting (nonblock={nonblock})"
                );
            }
        }
    }

    /// When one waiter reads EOF from a named pipe and the OS clears readiness for remaining readers (as macOS
    /// `select(2)` does), sibling waiters that were already ready still hear EOF without blocking if a new idle writer
    /// opens in between, and still read fresh data (clearing pending EOF for those behind them) if a new writer writes.
    #[test]
    fn a_named_pipes_end_reaches_siblings_after_read_clears_readiness() {
        use std::{os::unix::fs::OpenOptionsExt, sync::mpsc};
        const WAIT: Duration = Duration::from_secs(3);

        let open_ro = |path: &std::path::Path| {
            File::options()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
                .unwrap()
        };

        // 1. Idle new writer opens between `r2`'s EOF and blocking `r1_a`'s turn: `other` still gets its fair turn,
        //    blocking `r1_a` and non-blocking `r1_b` both hear EOF without hanging, and `w2`'s later bytes and EOF work.
        {
            let fifo = TempFifo::new("siblings-idle-w2");
            let r1_a = open_ro(&fifo.0);
            let r1_b = open_ro(&fifo.0);
            let w1 = File::options()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo.0)
                .unwrap();
            clear_nonblock(&r1_a);
            drop(w1);
            let r2 = open_ro(&fifo.0);

            let (tap, mut woken) = Tap::new().unwrap();
            let lending = Lending::without_a_thread(tap.clone());
            let loan_r2 = tap.lend(r2).unwrap();
            let loan_r1a = tap.lend(r1_a).unwrap();
            let loan_r1b = tap.lend(r1_b).unwrap();
            let (other, mut other_writer) = lending.lent();
            let other_fd = other.file.as_raw_fd();
            assert_eq!(loan_r2.id(), loan_r1a.id());
            assert_eq!(loan_r1a.id(), loan_r1b.id());
            assert!(loan_r2.id() < other.id());

            lending.recv(1, &loan_r2);
            lending.recv(2, &loan_r1a);
            lending.recv(3, &loan_r1b);
            lending.recv(4, &other);
            other_writer.write_all(b"x").unwrap();

            let (tell_r2, at_r2) = mpsc::channel();
            let (go_r2, wait_r2) = mpsc::channel();
            let its = tap.clone();
            let abort = tap.clone();
            let thread = thread::spawn(move || {
                let mut round = 0usize;
                its.run_with(&mut woken, move |fds, patience| {
                    round += 1;
                    match round {
                        1 => {
                            // All four waiters ready (exact macOS `select` behavior before first EOF read).
                            let last = fds.len().saturating_sub(1);
                            fds.iter().enumerate().map(|(i, _)| i < last).collect()
                        }
                        2 => {
                            let _ = tell_r2.send(());
                            let _ = wait_r2.recv();
                            // After `r2` read EOF, `select` only reports `other` ready.
                            fds.iter().map(|&fd| fd == other_fd).collect()
                        }
                        3 | 4 => {
                            if patience == Patience::Wait {
                                // Without `eof_pending`, Tap tries to sleep in `select` forever.
                                abort.end();
                            }
                            vec![false; fds.len()]
                        }
                        _ => match patience {
                            Patience::Wait => until_ready([], fds.iter().copied()),
                            Patience::Now => try_ready([], fds.iter().copied()),
                        },
                    }
                })
            });
            let lending = Lending {
                thread: Some(thread),
                ..lending
            };

            assert_eq!(lending.kernel.hears_within(WAIT), Some((1, 0, None)));
            at_r2.recv_timeout(WAIT).expect("tap reached round 2");
            // Open an idle new writer BEFORE `r1_a`'s turn so a blocking `read(r1_a)` would hang.
            let mut w2 = File::options()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo.0)
                .unwrap();
            go_r2.send(()).unwrap();

            lending.has(4, b"x");
            assert_eq!(
                lending.kernel.hears_within(WAIT),
                Some((2, 0, None)),
                "sibling waiters of a named pipe missed its end"
            );
            assert_eq!(
                lending.kernel.hears_within(WAIT),
                Some((3, 0, None)),
                "sibling waiters of a named pipe missed its end"
            );

            // Subsequent data and EOF from `w2` still reach `r1_a`.
            w2.write_all(b"after").unwrap();
            lending.recv(5, &loan_r1a);
            lending.has(5, b"after");
            drop(w2);
            lending.recv(6, &loan_r1a);
            assert_eq!(lending.kernel.hears_within(WAIT), Some((6, 0, None)));
            lending.ends();
        }

        // 2. If a new writer opens AND writes fresh bytes before `r1_a`'s turn, `r1_a` reads those bytes instead of a
        //    stale EOF, and `r1_b` behind it has its pending EOF cleared so it waits for `w2`.
        {
            let fifo = TempFifo::new("siblings-writing-w2");
            let r1_a = open_ro(&fifo.0);
            let r1_b = open_ro(&fifo.0);
            let w1 = File::options()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo.0)
                .unwrap();
            clear_nonblock(&r1_a);
            drop(w1);
            let r2 = open_ro(&fifo.0);

            let (tap, mut woken) = Tap::new().unwrap();
            let lending = Lending::without_a_thread(tap.clone());
            let loan_r2 = tap.lend(r2).unwrap();
            let loan_r1a = tap.lend(r1_a).unwrap();
            let loan_r1b = tap.lend(r1_b).unwrap();

            lending.recv(1, &loan_r2);
            lending.recv(2, &loan_r1a);
            lending.recv(3, &loan_r1b);

            let (tell_r2, at_r2) = mpsc::channel();
            let (go_r2, wait_r2) = mpsc::channel();
            let its = tap.clone();
            let thread = thread::spawn(move || {
                let mut round = 0usize;
                its.run_with(&mut woken, move |fds, patience| {
                    round += 1;
                    if round == 1 {
                        let last = fds.len().saturating_sub(1);
                        return fds.iter().enumerate().map(|(i, _)| i < last).collect();
                    }
                    if round == 2 {
                        let _ = tell_r2.send(());
                        let _ = wait_r2.recv();
                    }
                    match patience {
                        Patience::Wait => until_ready([], fds.iter().copied()),
                        Patience::Now => try_ready([], fds.iter().copied()),
                    }
                })
            });
            let lending = Lending {
                thread: Some(thread),
                ..lending
            };

            assert_eq!(lending.kernel.hears_within(WAIT), Some((1, 0, None)));
            at_r2.recv_timeout(WAIT).expect("tap reached round 2");
            let mut w2 = File::options()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo.0)
                .unwrap();
            w2.write_all(b"fresh").unwrap();
            go_r2.send(()).unwrap();

            lending.has(2, b"fresh");
            assert_eq!(
                lending.kernel.hears_within(Duration::from_millis(50)),
                None,
                "r1_b must wait for the live writer instead of receiving a stale EOF"
            );
            drop(w2);
            assert_eq!(lending.kernel.hears_within(WAIT), Some((3, 0, None)));
            lending.ends();
        }
    }
}

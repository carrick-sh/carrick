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
//! owns its own line of waiting programs, leftover bytes, and in-flight close. The thread polls only the first waiter of each
//! input, and reads into memory of its own. So once a request is cut, a read that hangs holds nothing of the machine. It can hang
//! if somebody else was faster. What it has read for a request that was cut, the next program on that same input gets first.
#[cfg(target_os = "linux")]
use crate::stdio::{FileNode, same_open_file};
use crate::{
    link::{ReplyTo, Room},
    lock,
    reactor::{Wake, Woken, refused, until_ready, went},
    stdio::{InputKey, InputPlace},
};
use carrick_wire::{HostError, wrong};
use std::{
    collections::{BTreeMap, VecDeque},
    fs::File,
    io::{self, ErrorKind, Read},
    mem::take,
    ops::Bound,
    os::fd::AsRawFd,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
};

/// At most this many distinct matchable inputs may hold leftover bytes at once. Each entry keeps one host file
/// descriptor open (plus up to 64 KiB of bytes), so 16 stays well below macOS's 256-descriptor default limit and caps
/// buffered leftovers at 1 MiB while still covering multi-input machines. When full, the oldest kept rest is evicted.
const MOST_KEPT_RESTS: usize = 16;

/// Which lent input a program reads from, worked out once when the input is lent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct InputId(u64);

/// Keeps an [`InputId`] live in [`Known`] for as long as any [`Loan`] or leftover bytes exist for it.
struct Group {
    id: InputId,
    /// Whether another loan can ever match this input. Unmatchable inputs never keep leftover bytes.
    matchable: bool,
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
    now: Mutex<Now>,
    wake: Wake,
}
/// What one program was lent: this process's input, under a descriptor of its own and its decided [`InputId`].
pub(crate) struct Loan {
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
#[derive(Default)]
struct Now {
    inputs: BTreeMap<InputId, Input>,
    /// Monotonic order so [`keep_rest`](Now::keep_rest) can evict the oldest kept rest once [`MOST_KEPT_RESTS`] is full.
    rest_seq: u64,
    /// The thread is in a read.
    reading: bool,
    /// From now on, nobody gets anything any more.
    over: bool,
}
#[derive(Default)]
struct Input {
    /// The first one that wants something gets it. The board sees to it that a program is in here once at most.
    line: VecDeque<Wish>,
    /// They were read for a program that is gone.
    rest: Option<Rest>,
    /// Bytes go into this one's memory, or its answer is on its way.
    filling: Option<Filling>,
}
impl Input {
    fn is_empty(&self) -> bool {
        self.line.is_empty() && self.rest.is_none() && self.filling.is_none()
    }
}
struct Wish {
    of: Arc<Loan>,
    room: Room,
}
struct Rest {
    /// Keeps the input's [`Group`] and descriptor alive while leftover bytes wait for the next program.
    _of: Arc<Loan>,
    bytes: Vec<u8>,
    kept_at: u64,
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
    /// The first in line for `ready`'s input, only if it is still `ready` itself.
    fn next_for(&self, ready: &Arc<Loan>) -> Option<&Wish> {
        if wrong!(AsksHostForEachWaiter) {
            for input in self.inputs.values() {
                for wish in &input.line {
                    drop(InputPlace::same(&wish.of.file, &ready.file));
                }
            }
        }
        let input = self.inputs.get(&ready.id())?;
        if wrong!(TheSecondGetsItFirst) {
            return input.line.iter().find(|one| Arc::ptr_eq(&one.of, ready));
        }
        input
            .line
            .front()
            .filter(|wish| Arc::ptr_eq(&wish.of, ready))
    }
    /// Nobody can cut it after this. The thread calls [`Tap::is_filled`] once it has its answer.
    fn takes(&mut self, of: &Arc<Loan>) -> Option<Room> {
        let input = self.inputs.get_mut(&of.id())?;
        let place = input.line.iter().position(|one| Arc::ptr_eq(&one.of, of))?;
        let Wish { of, room } = input.line.remove(place)?;
        input.filling = Some(Filling { of, closed: None });
        Some(room)
    }
    /// Stores `rest` for `id` if the input can be matched and the machine is still live.
    /// Returns any rejected, replaced, or evicted [`Rest`] values so the caller drops their descriptors outside [`Tap::now`].
    #[must_use]
    fn keep_rest(&mut self, id: InputId, mut rest: Rest) -> Vec<Rest> {
        let mut dropped = Vec::new();
        if self.over || !rest._of.group.matchable {
            dropped.push(rest);
            return dropped;
        }
        if wrong!(OneRestForAllInputs) {
            for input in self.inputs.values_mut() {
                if let Some(old) = input.rest.take() {
                    dropped.push(old);
                }
            }
            self.inputs.retain(|_, input| !input.is_empty());
        }
        self.rest_seq = self.rest_seq.wrapping_add(1);
        rest.kept_at = self.rest_seq;
        if let Some(old) = self.inputs.get_mut(&id).and_then(|input| input.rest.take()) {
            dropped.push(old);
        }
        while self
            .inputs
            .values()
            .filter(|input| input.rest.is_some())
            .count()
            >= MOST_KEPT_RESTS
        {
            let Some((&oldest_id, _)) = self
                .inputs
                .iter()
                .filter_map(|(key, input)| input.rest.as_ref().map(|one| (key, one.kept_at)))
                .min_by_key(|(_, kept_at)| *kept_at)
            else {
                break;
            };
            if let Some(input) = self.inputs.get_mut(&oldest_id)
                && let Some(old) = input.rest.take()
            {
                dropped.push(old);
                if input.is_empty() {
                    self.inputs.remove(&oldest_id);
                }
            }
        }
        self.inputs.entry(id).or_default().rest = Some(rest);
        dropped
    }
}

impl Tap {
    pub fn new() -> io::Result<(Arc<Tap>, Woken)> {
        let (wake, woken) = Wake::new()?;
        let (known, now) = (Mutex::default(), Mutex::default());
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
                    });
                    known.by_place.insert(key, Arc::downgrade(&group));
                    group
                }
            }
            #[cfg(target_os = "linux")]
            InputPlace::OpenFile(node) => self.lend_open_file(node, &file)?,
        };
        let is_over = AtomicBool::new(false);
        Ok(Arc::new(Loan {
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
        now.inputs
            .entry(id)
            .or_default()
            .line
            .push_back(Wish { of, room });
        drop(now);
        self.wake.wake()
    }
    /// The program gets nothing more. Whoever calls this answers all that still waited for something, with [`HostError::Closed`]. If the
    /// thread has read something already and is just handing it over, that still comes.
    pub fn takes_back(&self, of: &Arc<Loan>) -> Vec<Room> {
        let (cut, wake) = {
            let mut now = lock(&self.now);
            of.is_over.store(true, Relaxed);
            let id = of.id();
            let Some(input) = now.inputs.get_mut(&id) else {
                return Vec::new();
            };
            // The kernel may have the bytes that we are still busy with, and have asked for more.
            if input.filling.is_some() && wrong!(ACloseSeesOnlyTheFirst) {
                return Vec::new();
            }
            let was_front = input
                .line
                .front()
                .is_some_and(|one| Arc::ptr_eq(&one.of, of));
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
            let wake = was_front && !input.line.is_empty();
            if input.is_empty() {
                now.inputs.remove(&id);
            }
            (cut, wake)
        };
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
        let mut bytes = Vec::new();
        let mut after: Option<InputId> = None;
        loop {
            woken.empty();
            let (with_rest, fronts): (Option<InputId>, Vec<Arc<Loan>>) = {
                let now = lock(&self.now);
                if now.over {
                    return;
                }
                let with_rest = inputs_after(&now.inputs, after).find_map(|(&id, input)| {
                    (input.rest.is_some() && !input.line.is_empty()).then_some(id)
                });
                let fronts = if with_rest.is_some() {
                    Vec::new()
                } else if wrong!(TheSecondGetsItFirst) {
                    inputs_after(&now.inputs, after)
                        .filter_map(|(_, input)| input.line.back().map(|one| one.of.clone()))
                        .collect()
                } else {
                    inputs_after(&now.inputs, after)
                        .filter_map(|(_, input)| input.line.front().map(|one| one.of.clone()))
                        .collect()
                };
                (with_rest, fronts)
            };
            if let Some(id) = with_rest {
                if self.gives_the_rest(id) {
                    after = Some(id);
                }
                continue;
            }
            let files = fronts.iter().map(|of| of.file.as_raw_fd());
            let ready = until_ready([], files.chain([woken.as_raw_fd()]));
            let ready = fronts
                .into_iter()
                .zip(ready)
                .find(|(_, is_ready)| *is_ready);
            if let Some((of, _)) = ready {
                let id = of.id();
                if self.read(&of, &mut bytes) {
                    after = Some(id);
                }
            }
        }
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
            let Some(Wish { of, room }) = input.line.pop_front() else {
                input.rest = Some(rest);
                return false;
            };
            input.filling = Some(Filling { of, closed: None });
            (rest, room)
        };
        let count = room.fill(&rest.bytes);
        rest.bytes.drain(..count);
        let left = Some(rest).filter(|rest| !rest.bytes.is_empty() && !wrong!(TheRestIsLost));
        self.is_filled(id, left);
        true
    }
    /// One read for `ready`, only if it is still first in line on its input. It may take for ever.
    /// Returns `false` if `ready` was no longer first in line (or returned `WouldBlock`) so the caller asks `poll` again.
    fn read(&self, ready: &Arc<Loan>, bytes: &mut Vec<u8>) -> bool {
        let (of, most, kept) = {
            let mut now = lock(&self.now);
            let (of, most) = match now.next_for(ready) {
                Some(wish) => (wish.of.clone(), wish.room.len()),
                // If it has been cut or replaced at the front since we looked, ask `poll` again.
                None if wrong!(TakesWhatNobodyWants) => (ready.clone(), 1),
                None => return false,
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
        let (room, evicted) = {
            let mut now = lock(&self.now);
            now.reading = false;
            // Somebody was faster, and whoever shares it has seen to it that this doesn't hang.
            if (done.as_ref()).is_err_and(|why| why.kind() == ErrorKind::WouldBlock) {
                return false;
            }
            let room = kept.or_else(|| now.takes(&of));
            let evicted = if room.is_none() && !some.is_empty() && !wrong!(AKillTakesTheInput) {
                let rest = Rest {
                    _of: of.clone(),
                    bytes: some.to_vec(),
                    kept_at: 0,
                };
                now.keep_rest(of.id(), rest)
            } else {
                Vec::new()
            };
            (room, evicted)
        };
        drop(evicted);
        let Some(room) = room else {
            return true;
        };
        match done {
            Ok(_) => _ = room.fill(some),
            why => room.answer(went(why)),
        }
        self.is_filled(of.id(), None);
        true
    }
    fn is_filled(&self, id: InputId, rest: Option<Rest>) {
        let (filling, evicted) = {
            let mut now = lock(&self.now);
            let evicted = match rest {
                Some(rest) => now.keep_rest(id, rest),
                None => Vec::new(),
            };
            let filling = now
                .inputs
                .get_mut(&id)
                .and_then(|input| input.filling.take());
            if now.inputs.get(&id).is_some_and(Input::is_empty) {
                now.inputs.remove(&id);
            }
            (filling, evicted)
        };
        drop(evicted);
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
            now.inputs.retain(|_, input| !input.is_empty());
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
        assert!(tap.read(&one, &mut Vec::new()));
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
        assert!(!tap.read(&one, &mut Vec::new()));
        assert!(tap.read(&same, &mut Vec::new()));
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
        assert!(!tap.read(&same, &mut Vec::new()));
        assert!(tap.read(&one, &mut Vec::new()));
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
        assert!(!tap.read(&same, &mut Vec::new()));
        assert!(!tap.read(&one, &mut Vec::new()));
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
        assert!(tap.read(&two, &mut Vec::new()));
        lending.has(2, b"01234");
        assert!(tap.read(&one, &mut Vec::new()));
        lending.has(1, b"56789");

        #[cfg(target_os = "linux")]
        {
            let two_again = lending.again(&two);
            if same_open_file(&two.file, &two_again.file) {
                assert_eq!(two.id(), two_again.id());
                lending.recv_most(3, &two, 2);
                lending.recv_most(4, &two_again, 3);
                assert!(tap.read(&two, &mut Vec::new()));
                lending.has(3, b"56");
                assert!(tap.read(&two_again, &mut Vec::new()));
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
        let evicted = lock(&tap.now).keep_rest(
            first.id(),
            Rest {
                _of: first.clone(),
                bytes: b"from first".to_vec(),
                kept_at: 0,
            },
        );
        drop(evicted);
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
        let evicted = lock(&tap.now).keep_rest(
            null_one.id(),
            Rest {
                _of: null_one,
                bytes: b"from null".to_vec(),
                kept_at: 0,
            },
        );
        drop(evicted);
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
        let evicted = lock(&lending.tap.now).keep_rest(
            of.id(),
            Rest {
                _of: of,
                bytes,
                kept_at: 0,
            },
        );
        drop(evicted);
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
        assert!(served);
        lending.has(1, b"first");
        assert_eq!(
            calls, 0,
            "choosing who is next asked the host for waiting descriptors"
        );

        let evicted = lock(&tap.now).keep_rest(
            one.id(),
            Rest {
                _of: one.clone(),
                bytes: b"leftover".to_vec(),
                kept_at: 0,
            },
        );
        drop(evicted);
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
        assert!(!lending.tap.read(&file, &mut Vec::new()));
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
        assert!(!tap.read(&one, &mut Vec::new()));
        assert_eq!(
            lending.kernel.hears_within(Duration::ZERO),
            None,
            "read used a descriptor that poll did not name"
        );
        assert!(tap.read(&same, &mut Vec::new()));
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
        assert!(!served);
        reader.join().unwrap();
        writer.write_all(b"for second").unwrap();
        assert!(tap.read(&same, &mut Vec::new()));
        lending.has(2, b"for second");
    }
}

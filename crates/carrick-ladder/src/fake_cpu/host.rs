//! A host for a kernel on the fake CPU. It never answers by itself: the test takes each request when it wants
//! to, keeps it for as long as it wants to, and answers what it wants to.
//!
//! So nobody has to wait for some time to see that a kernel does *not* do something. When every CPU sleeps and
//! nothing is on its way to one, only the host can go on, and [`Host::next_request`] says so.
//!
//! It remembers what the kernel has asked for, and a request that breaks a rule of the protocol ends the test.
use super::{Machine, Power, Setup, book::Book, here, machine, place, threads};
use carrick_arch::*;
use carrick_machine::{Noted, counts, crashes, trace};
use carrick_wire::{
    BootRecord, Command, Count, CpuRings, HostError, MAX_CPUS, Out, Reply, Request, Slot, SlotId,
    SlotTable, Span, StreamId, bytes_of,
};
use std::{
    collections::VecDeque,
    fs::File,
    ops::Range,
    sync::{
        MutexGuard,
        atomic::Ordering::{Acquire, Relaxed, Release},
    },
};

/// The test's end of a machine that runs a kernel. There is one, so a ring has one sender.
pub struct Host {
    machine: &'static Machine,
}
/// What the kernel wants, and the right to answer it once.
#[derive(Debug)]
pub struct Asked {
    /// Who asks, and gets the answer.
    pub cpu: CpuId,
    slot: SlotId,
    pub request: Request,
}
/// An interrupt on its way to this CPU, which has an answer.
#[must_use = "the CPU may sleep, and hears of its answer only with this"]
#[derive(Debug)]
pub struct Late(CpuId);
/// What the kernel has sent, and nobody has taken.
#[derive(Default)]
pub(super) struct Inbox {
    asked: VecDeque<Asked>,
    /// How often a CPU has rung.
    bells: u64,
    book: Book,
}

impl Inbox {
    /// A `Close` that says more than have come.
    fn is_early(&self, asked: &Asked) -> bool {
        matches!(asked.request, Request::Close { stream, .. } if self.book.is_early(stream))
    }
    fn takes(&mut self, asked: Asked) {
        self.book.hears(&asked.request);
        let mut closes = None;
        if let Request::Recv { stream: of, .. } = asked.request {
            let is_its = |asked: &Asked| matches!(asked.request, Request::Close { stream, .. } if stream == of);
            let place = self.asked.iter().position(is_its);
            closes = place.and_then(|n| self.asked.remove(n))
        }
        self.asked.push_back(asked);
        self.asked.extend(closes)
    }
}

impl Host {
    /// Starts a machine as [`FakeCpu::boot`](super::FakeCpu::boot) does, and doesn't wait for its end.
    pub fn boot(setup: Setup, main: fn(&'static BootRecord, CpuId) -> !) -> Host {
        let (machine, _) = threads::start(setup, main, true);
        Host { machine }
    }
    /// Where a CPU is that is about to map a new kernel stack, for [`hold`](Host::hold). It has no locks there.
    /// No program has such an address.
    pub const NEW_STACK: u64 = 1 << 63;
    /// Where a thread is that is about to leave its CPU, and has said already what it waits for. It has no locks
    /// there either.
    pub const LEAVES: u64 = Host::NEW_STACK + 1;
    /// The same for a CPU that is about to wake another one, and this for each CPU.
    pub(super) const WAKES: u64 = Host::NEW_STACK + 2;
    /// From now on this CPU stops when it's about to wake another one. That one is still asleep then. If a thread has
    /// just been woken under a spinlock, the lock is open again.
    pub fn hold_waker(&mut self, cpu: CpuId) {
        self.hold(Host::WAKES + u64::from(cpu.0))
    }
    pub fn let_go_waker(&mut self, cpu: CpuId) {
        self.let_go(Host::WAKES + u64::from(cpu.0))
    }
    /// The same for a CPU that has slept and has just been woken, and this for each CPU.
    pub const WOKEN: u64 = Host::WAKES + 64;
    /// From now on this CPU stops once somebody has woken it, before it looks why. So whoever was to run there waits for another CPU.
    pub fn hold_woken(&mut self, cpu: CpuId) {
        self.hold(Host::WOKEN + u64::from(cpu.0))
    }
    pub fn let_go_woken(&mut self, cpu: CpuId) {
        self.let_go(Host::WOKEN + u64::from(cpu.0))
    }
    /// The same for a CPU that is about to ring for the host, and this for each CPU.
    pub(super) const RINGS: u64 = Host::WOKEN + MAX_CPUS as u64;
    /// The same for a CPU that is about to activate a space, and this for each CPU.
    pub(super) const ACTIVATES: u64 = Host::RINGS + MAX_CPUS as u64;
    /// Where a CPU is that has just finished copying an address space, before `duplicate_with`'s
    /// closure runs.
    pub const AFTER_COPY: u64 = Host::ACTIVATES + MAX_CPUS as u64;
    /// Where a CPU is between chunks of copying an address space while `layout.is_forking` is true.
    pub const IN_FORK: u64 = Host::AFTER_COPY + 1;
    /// Where a leaving thread is inside `clear_tid`, right after waking a joiner and before exiting.
    pub const AFTER_CLEAR_TID: u64 = Host::IN_FORK + 1;
    /// Once a process has said what it has used, before its last thread leaves its family.
    pub const AFTER_THE_LAST_COUNT: u64 = Host::AFTER_CLEAR_TID + 1;
    /// The same for a CPU that has just refused a number of the program's to its kernel, and this for each CPU.
    pub(super) const REFUSES: u64 = Host::AFTER_THE_LAST_COUNT + 1;
    /// The same for a CPU that is about to change a limit of a process, and this for each CPU.
    pub(super) const LIMITS: u64 = Host::REFUSES + MAX_CPUS as u64;
    /// From here on the places are a test's own, for [`stops_at`].
    pub const A_TESTS_OWN: u64 = Host::LIMITS + MAX_CPUS as u64;
    /// The same for a CPU in the middle of writing a page that shows the time, and this for each CPU. It has the page's own lock there, and no
    /// other. These places are far from a test's own.
    pub(super) const SHOWS_THE_TIME: u64 = Host::A_TESTS_OWN + (1 << 32);
    /// From now on this CPU stops when it's about to write a time into such a page.
    pub fn hold_the_time(&mut self, cpu: CpuId) {
        self.hold(Host::SHOWS_THE_TIME + u64::from(cpu.0))
    }
    pub fn let_go_the_time(&mut self, cpu: CpuId) {
        self.let_go(Host::SHOWS_THE_TIME + u64::from(cpu.0))
    }
    /// Whether it stands there.
    pub fn is_writing_the_time(&self, cpu: CpuId) -> bool {
        let there = Host::SHOWS_THE_TIME + u64::from(cpu.0);
        self.held().contains(&(cpu, there))
    }
    /// From now on this CPU stops when it's about to activate a space. It has no locks there.
    pub fn hold_activates(&mut self, cpu: CpuId) {
        self.hold(Host::ACTIVATES + u64::from(cpu.0))
    }
    pub fn let_go_activates(&mut self, cpu: CpuId) {
        self.let_go(Host::ACTIVATES + u64::from(cpu.0))
    }
    /// From now on this CPU stops each time it has refused a number of the program's to its kernel. The kernel hasn't heard of that yet, and
    /// may have a lock: a futex's.
    pub fn hold_refusals(&mut self, cpu: CpuId) {
        self.hold(Host::REFUSES + u64::from(cpu.0))
    }
    /// It goes on to its next one.
    pub fn let_one_refusal_pass(&mut self, cpu: CpuId) {
        self.let_one_pass(Host::REFUSES + u64::from(cpu.0))
    }
    /// Whether it stands there.
    pub fn has_refused(&self, cpu: CpuId) -> bool {
        self.held()
            .contains(&(cpu, Host::REFUSES + u64::from(cpu.0)))
    }
    /// From now on this CPU stops when it's about to change a limit of a process. It hasn't looked yet at the one that holds, and has no
    /// locks there.
    pub fn hold_limits(&mut self, cpu: CpuId) {
        self.hold(Host::LIMITS + u64::from(cpu.0))
    }
    pub fn let_go_limits(&mut self, cpu: CpuId) {
        self.let_go(Host::LIMITS + u64::from(cpu.0))
    }
    /// Whether it stands there.
    pub fn is_about_to_change_a_limit(&self, cpu: CpuId) -> bool {
        self.held()
            .contains(&(cpu, Host::LIMITS + u64::from(cpu.0)))
    }
    /// From now on this CPU stops when it's about to ring. The host hears nothing of what lies in its outbox then, and other CPUs go
    /// on. It has no locks there.
    pub fn hold_bell(&mut self, cpu: CpuId) {
        self.hold(Host::RINGS + u64::from(cpu.0))
    }
    pub fn let_go_bell(&mut self, cpu: CpuId) {
        self.let_go(Host::RINGS + u64::from(cpu.0))
    }
    /// Whether it stands there.
    pub fn is_about_to_ring(&self, cpu: CpuId) -> bool {
        self.held().contains(&(cpu, Host::RINGS + u64::from(cpu.0)))
    }
    /// Whoever comes to `at` in its program's memory stops there, before it has read or written anything of that
    /// page, and goes on after [`let_go`](Host::let_go). So a test can have two CPUs meet in the middle of a copy.
    pub fn hold(&mut self, at: u64) {
        self.machine.power().holds.push(at);
        self.machine.holds.store(true, Release)
    }
    /// Who is held now, and where. Once there is no [`next_request`](Host::next_request), nobody else is on the
    /// way there.
    pub fn held(&self) -> Vec<(CpuId, u64)> {
        let held = self.machine.power().held;
        let one = |(cpu, at): (u32, Option<u64>)| Some((CpuId(cpu), at?));
        (0..).zip(held).filter_map(one).collect()
    }
    /// From here on nobody is held at `at` any more.
    pub fn let_go(&mut self, at: u64) {
        let mut power = self.machine.power();
        power.holds.retain(|hold| *hold != at);
        for (one, held) in self.machine.cpus.iter().zip(&mut power.held) {
            if held.take_if(|held| *held == at).is_some() {
                one.woken.notify_one()
            }
        }
    }
    /// Nobody else stops at `at` from now on. Whoever is held there stays until [`let_go`](Host::let_go).
    pub fn hold_nobody_else(&mut self, at: u64) {
        self.machine.power().holds.retain(|hold| *hold != at)
    }
    /// Lets whoever is held at `at` go on, while keeping `at` held for whoever comes next.
    pub fn let_one_pass(&mut self, at: u64) {
        let mut power = self.machine.power();
        for (one, held) in self.machine.cpus.iter().zip(&mut power.held) {
            if held.take_if(|held| *held == at).is_some() {
                one.woken.notify_one()
            }
        }
    }
    /// The next request, but for the one that wants a command. `None` if the kernel sleeps, and will until the
    /// host does something. A CPU that is held counts as one that sleeps. Or the kernel has halted.
    ///
    /// A `Close` may say that a `Recv` is still to come. As `carrick`'s own host does, this one keeps it until then, and the `Recv` is
    /// first.
    pub fn next_request(&mut self) -> Option<Asked> {
        self.take(|request| !matches!(request, Request::NextCommand { .. }))
    }
    fn take(&mut self, wanted: fn(&Request) -> bool) -> Option<Asked> {
        let (mut power, first) = self.find(wanted)?;
        power.inbox.asked.remove(first)
    }
    fn find(&self, wanted: fn(&Request) -> bool) -> Option<(MutexGuard<'_, Power>, usize)> {
        let first = |power: &Power| {
            let mut asked = power.inbox.asked.iter();
            asked.position(|asked| wanted(&asked.request) && !power.inbox.is_early(asked))
        };
        let power = self.machine.wait_while(|power| {
            first(power).is_none()
                && power.halted.is_empty()
                && !self.machine.waits_for_a_host(power)
        });
        self.has_not_given_up(&power);
        let first = first(&power)?;
        Some((power, first))
    }
    /// Waits until every CPU sleeps or is held, or the kernel has halted. After a boot all of the kernel's own threads sleep then.
    pub fn waits_until_it_rests(&self) {
        let rests = self
            .machine
            .wait_while(|power| power.halted.is_empty() && !self.machine.waits_for_a_host(power));
        self.has_not_given_up(&rests)
    }
    /// Every CPU that is in [`idle`](carrick_arch::Arch::idle) now. Whoever is in this list and in a later one has slept on all the time.
    pub fn naps(&self) -> Vec<Nap> {
        let all = self.machine.cpus.iter();
        let naps = all.map(|one| {
            Nap(
                one.head.id,
                one.naps.load(std::sync::atomic::Ordering::Acquire),
            )
        });
        naps.filter(|nap| !nap.1.is_multiple_of(2)).collect()
    }
    /// The latest trace notes of each CPU, oldest first.
    pub fn trace(&self) -> Vec<Vec<Noted>> {
        trace(&self.machine.ram, self.machine.record())
    }
    /// If the idle check finds something, the kernel says so in its crash record, and sends nothing more.
    fn has_not_given_up(&self, power: &Power) {
        if power.has_failed() {
            let all = crashes(&self.machine.ram, self.machine.record());
            let all: Vec<_> = all.iter().map(ToString::to_string).collect();
            panic!("the kernel has given up: {}", all.join("; "))
        }
    }
    pub fn answer(&mut self, asked: Asked, reply: Reply) {
        if let Some(late) = self.answer_ahead(asked, reply) {
            self.interrupts(late)
        }
    }
    /// The answer is there, and its interrupt is still on its way. So another CPU may hear of a later answer first. `None` if the CPU
    /// looks by itself.
    #[must_use]
    pub fn answer_ahead(&mut self, asked: Asked, reply: Reply) -> Option<Late> {
        self.hand_over(&asked, reply).then_some(Late(asked.cpu))
    }
    pub fn interrupts(&mut self, Late(cpu): Late) {
        let one = self.machine.cpu(cpu);
        if one.head.pending.fetch_or(CpuHead::HOST, Release) == 0 {
            self.machine.interrupt(one)
        }
    }
    /// The host may do that at any time. No answer has come with it.
    pub fn interrupts_for_nothing(&mut self, cpu: CpuId) {
        self.interrupts(Late(cpu))
    }
    /// These bytes have come for a `Recv`. They go where it says, and on from where the ring begins.
    pub fn brings(&mut self, asked: Asked, bytes: &[u8]) {
        self.brings_and_says(asked, bytes, None)
    }
    /// And why there will be no more.
    pub fn brings_and_says(&mut self, asked: Asked, bytes: &[u8], error: Option<HostError>) {
        let Request::Recv {
            ring, first, room, ..
        } = asked.request
        else {
            panic!("it wants no bytes: {asked:?}")
        };
        assert!(bytes.len() <= room as usize, "there is no room for these");
        let start = ring.piece(first, bytes.len() as u64);
        let (one, two) = bytes.split_at(start.len as usize);
        let rest = Span {
            at: ring.at,
            len: two.len() as u32,
        };
        for (to, some) in [(start, one), (rest, two)] {
            let to = self.machine.ram.bytes(to.at, to.len.into());
            to.expect("bytes in RAM").copy_from(some)
        }
        let count = bytes.len() as u64;
        self.answer(asked, Reply { count, error })
    }
    /// The kernel takes the answer by itself just before the host looks whether it has. So there's no interrupt, as
    /// `carrick`'s host sends none then. The test sees to it that the CPU is about to look.
    pub fn answer_without_interrupt(&mut self, asked: Asked, reply: Reply) {
        let too_early = !self.hand_over(&asked, reply);
        assert!(!too_early, "the CPU has yet to look for another answer")
    }
    /// True if the CPU may have stopped looking, and wants an interrupt.
    fn hand_over(&mut self, asked: &Asked, reply: Reply) -> bool {
        let mut power = self.machine.power();
        power.inbox.book.answers(&asked.request, &reply);
        drop(power);
        self.machine.slot(asked.slot).answer(reply);
        self.machine.rings(asked.cpu).replies.push(asked.slot)
    }
    /// Time stands still from here on, but for [`time_passes`](Host::time_passes). So a kernel that waits for a time
    /// only goes on if the test does something. Says where it stands.
    pub fn stop_the_clock(&mut self) -> Ticks {
        self.machine.note_slice_ended();
        let mut state = self.machine.clock.lock().expect("a panic ends the process");
        let mut stands = self.machine.stands.write().expect("nobody panics here");
        let now = stands.unwrap_or_else(|| self.machine.runs());
        #[cfg(carrick_planted)]
        if carrick_wire::wrong!(TheClockGoesBack) {
            // A CPU looks at it after this one, and before it stands.
            drop(stands);
            let began = std::time::Instant::now();
            while self.machine.seen.load(std::sync::atomic::Ordering::Relaxed) <= now.0 {
                assert!(began.elapsed().as_secs() < 60, "no CPU looks at the clock");
                std::thread::yield_now()
            }
            stands = self.machine.stands.write().expect("nobody panics here");
        }
        *stands = Some(now);
        *state = super::ClockState::Stopped;
        now
    }
    /// Lets the clock run (spawning per-CPU clock threads once). By default the clock stands still.
    pub fn let_the_clock_run(&mut self) {
        self.machine.let_the_clock_run()
    }
    /// The clock has been stopped, and shows a later time now. No alarm rings, as if each one were a little late.
    pub fn time_passes(&mut self, by: Ticks) {
        let mut stands = self.machine.stands.write().expect("nobody panics here");
        let Ticks(before) = stands.expect("nobody has stopped the clock");
        *stands = Some(Ticks(before + by.0))
    }
    /// The clock has been stopped. From now on it moves on by so much each time a CPU goes to its program, and an alarm of that CPU that is due by
    /// then rings before the program has done anything. On a slow CPU that way is long, and a thread may sleep for less.
    pub fn the_way_out_takes(&mut self, Ticks(takes): Ticks) {
        self.machine.the_way_out_takes.store(takes, Relaxed)
    }
    /// From now on this CPU's counter is so far behind the others', as those of real CPUs may be by a little (#5028). If a thread has just
    /// heard of a time there, that is as if it had moved to such a CPU.
    pub fn falls_behind(&mut self, cpu: CpuId, by: Ticks) {
        self.machine.cpu(cpu).behind.store(by.0, Relaxed)
    }
    /// Rings every CPU's alarm that is due at the stopped clock's current time, and says how many rang.
    pub fn ring_due(&mut self) -> usize {
        let now = self.machine.stands().expect("nobody has stopped the clock");
        let mut rang = 0;
        for one in &self.machine.cpus {
            let alarm = one.alarm();
            if alarm.is_some_and(|at| at <= one.says(now)) {
                self.machine.ring(one, alarm);
                rang += 1;
            }
        }
        rang
    }
    /// Sets the wall clock, as the host's clock thread does.
    pub fn set_wall(&mut self, to: carrick_wire::Setting) {
        let wall = place(Frame(self.machine.record().wall / PAGE as u64));
        // SAFETY: the loader put it at the start of a page, for ever, and all its uses are atomic.
        let clock: &carrick_wire::WallClock = unsafe { wall.cast().as_ref() };
        clock.set(to);
    }
    /// Waits until the kernel wants a command, which it doesn't get yet. False as for [`command`](Host::command).
    #[must_use]
    pub fn wants_command(&self) -> bool {
        let question = self.find(|request| matches!(request, Request::NextCommand { .. }));
        question.is_some()
    }
    /// Once the kernel wants a command. False if it sleeps, and doesn't want one before the host has answered
    /// something else.
    #[must_use]
    pub fn command(&mut self, command: &Command, payload: &[u8]) -> bool {
        let Some((asked, reply)) = self.write(command, payload) else {
            return false;
        };
        self.answer(asked, reply);
        true
    }
    /// The same, [without an interrupt](Host::answer_without_interrupt).
    #[must_use]
    pub fn command_without_interrupt(&mut self, command: &Command) -> bool {
        let Some((asked, reply)) = self.write(command, &[]) else {
            return false;
        };
        self.answer_without_interrupt(asked, reply);
        true
    }
    fn write(&mut self, command: &Command, payload: &[u8]) -> Option<(Asked, Reply)> {
        let asked = self.take(|request| matches!(request, Request::NextCommand { .. }))?;
        let Request::NextCommand { into } = asked.request else {
            unreachable!("we asked for one of those")
        };
        let into = self.machine.ram.bytes(into.at, into.len.into());
        let into = into.expect("a buffer in RAM");
        self.machine.power().inbox.book.tells(command);
        let mut len = 0;
        for part in [bytes_of(command), payload] {
            into.part(len, part.len())
                .expect("a command that fits")
                .copy_from(part);
            len += part.len()
        }
        let count = len as u64;
        Some((asked, Reply { count, error: None }))
    }
    /// Maps a packed file, as `carrick` does before it sends the launch. This is where.
    pub fn map_image(&mut self, file: &File) -> Range<Gpa> {
        self.machine.map_image(file)
    }
    /// Nobody will ever answer the kernel's question for a command, and it hears that.
    pub fn drop_the_question(&mut self) {
        let asked = self.take(|request| matches!(request, Request::NextCommand { .. }));
        let error = Some(HostError::Unanswered);
        self.answer(asked.expect("it hasn't asked"), Reply { count: 0, error })
    }
    pub fn bytes(&self, from: Span) -> Vec<u8> {
        let from = self.machine.ram.bytes(from.at, from.len.into());
        let from = from.expect("bytes in RAM");
        let mut to = vec![0; from.len()];
        from.copy_to(&mut to);
        to
    }
    /// What a `Send` has for the host now, behind the bytes that it took already. The program may write more meanwhile.
    pub fn waiting(&self, send: &Asked, taken: usize) -> Vec<u8> {
        let Request::Send { ring, first, .. } = send.request else {
            panic!("it sends nothing: {send:?}")
        };
        let slot = self.machine.slot(send.slot);
        let piece = slot.waiting(ring, first + taken as u64);
        self.bytes(piece.expect("no more than the ring holds"))
    }
    /// How many streams are to close once a `Recv` has come that is still in another CPU's outbox.
    pub fn early_closes(&self) -> usize {
        let inbox = &self.machine.power().inbox;
        let early = inbox.asked.iter().filter(|asked| inbox.is_early(asked));
        early.count()
    }
    /// The kernel doesn't use this stream any more. So a `Recv` about it gets no bytes.
    pub fn is_closing(&self, stream: StreamId) -> bool {
        self.machine.power().inbox.book.is_closing(stream)
    }
    /// How often a CPU has rung for the host.
    pub fn bells(&self) -> u64 {
        self.machine.power().inbox.bells
    }
    /// Pool addresses of anonymous shared `MemObject`s allocated since boot, in order.
    pub fn zero_objects(&self) -> Vec<usize> {
        self.machine.power().zero_objects.clone()
    }
    /// Number of threads told in each non-empty `Members::tells_more` hold since boot.
    pub fn told_in_holds(&self) -> Vec<usize> {
        self.machine.power().told_in_holds.clone()
    }
    /// How often the CPUs have taken a spinlock: the kernel's, or an object's own. Exact while the kernel sleeps.
    ///
    /// Bare: a count of locks.
    pub fn locks(&self) -> u64 {
        super::LOCKS.load(std::sync::atomic::Ordering::Relaxed)
    }
    /// How often that was the kernel's one lock, for which every other CPU may have to wait.
    ///
    /// Bare: a count of locks.
    pub fn kernels_locks(&self) -> u64 {
        super::KERNELS_LOCKS.load(std::sync::atomic::Ordering::Relaxed)
    }
    /// The most places in a gate's queue that a CPU has looked at in one hold, since this was asked last. Exact while the kernel sleeps.
    ///
    /// Bare: a count of looks.
    pub fn take_most_looks(&self) -> u64 {
        super::MOST_LOOKS.swap(0, std::sync::atomic::Ordering::Relaxed)
    }
    /// How often each [`Count`] has happened, in its order. Exact while the kernel sleeps.
    pub fn counts(&self) -> [u64; Count::ALL] {
        counts(&self.machine.ram, self.machine.record())
    }
    /// What the kernel has in use now. Exact while it sleeps.
    pub fn out(&self) -> Out {
        let counts = self.counts();
        Out::of(|what| counts[what as usize]).expect("more came back than was out")
    }
    /// Waits until every CPU has halted, and wants each to be content, and nothing to be left of any program.
    pub fn wait_for_the_end(self) {
        let cpus = self.machine.cpus.len();
        let power = self
            .machine
            .wait_while(|power| power.halted.len() < cpus && !self.machine.waits_for_a_host(power));
        self.machine.note_slice_ended();
        self.has_not_given_up(&power);
        let codes: Vec<_> = power.halted.iter().map(|(_, code)| *code).collect();
        assert_eq!(codes, vec![HaltCode::DONE; cpus], "how the CPUs halted");
        assert!(power.inbox.asked.is_empty(), "requests that nobody took");
        assert!(
            power.inbox.book.is_empty(),
            "a job or a stream that the kernel has forgotten"
        );
        drop(power);
        let left = self.out();
        assert_eq!(
            left,
            Out::NOTHING,
            "frames, pieces of the heap and kernel stacks never came back"
        )
    }
}

/// One sleep of one CPU. The next one of the same CPU is another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nap(CpuId, usize);

/// How often that has happened, over all CPUs. For a test that is itself in the kernel, and [`Host::counts`] for one outside.
pub fn total(what: Count) -> u64 {
    counts(&machine().ram, machine().record())[what as usize]
}

/// For a test that is itself in the kernel: it stops here if its other half [holds](Host::hold) this place, which is no address of a
/// program. It may have no lock.
pub fn stops_at(place: u64) {
    machine().stop_if_held(place, 1)
}

/// All that this CPU has sent is the host's from here on.
///
/// It takes a lock, so a CPU that rings also sees what those did that rang before. No real doorbell promises that,
/// so Miri misses a kernel that relies on it.
pub(super) fn doorbell() {
    let (machine, cpu) = (machine(), here());
    machine.stop_if_held(Host::RINGS + u64::from(cpu.0), 1);
    let mut new = Vec::new();
    while let Some(slot) = machine
        .rings(cpu)
        .outbox
        .pop()
        .expect("a slot of the table")
    {
        let request = machine
            .slot(slot)
            .asked()
            .expect("a request that makes sense");
        new.push(Asked { cpu, slot, request })
    }
    assert!(!new.is_empty(), "a CPU rings, and there is nothing");
    let mut power = machine.power();
    new.into_iter().for_each(|asked| power.inbox.takes(asked));
    power.inbox.bells += 1;
    machine.over.notify_one()
}
impl Machine {
    /// This CPU is about to touch these bytes of its program.
    pub(super) fn stop_if_held(&self, at: u64, len: usize) {
        if !self.holds.load(Acquire) {
            return;
        }
        let (one, me) = (self.cpu(here()), here().0 as usize);
        let mut power = self.power();
        let hold = |hold: &&u64| (at..at + len as u64).contains(*hold);
        let Some(hold) = power.holds.iter().find(hold).copied() else {
            return;
        };
        power.held[me] = Some(hold);
        self.over.notify_one();
        one.stops.fetch_add(1, Relaxed);
        let held = |power: &mut Power| power.held[me].is_some();
        let power = one.woken.wait_while(power, held);
        drop(power.expect("a panic ends the process"));
        one.stops.fetch_add(1, Relaxed);
    }
    fn record(&self) -> &'static BootRecord {
        self.hosted.get().expect("this kernel has no host")
    }
    fn table(&self) -> &'static SlotTable {
        let table = place(Frame(self.record().slots / PAGE as u64));
        // SAFETY: the loader put it at the start of a page, for ever, and all its uses are atomic.
        unsafe { table.cast().as_ref() }
    }
    fn slot(&self, slot: SlotId) -> &'static Slot {
        &self.table().slots[slot.0 as usize]
    }
    fn rings(&self, cpu: CpuId) -> &'static CpuRings {
        &self.table().cpus[cpu.0 as usize]
    }
}

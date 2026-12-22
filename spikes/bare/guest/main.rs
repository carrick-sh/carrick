//! The bare guest: no kernel, only what each measurement needs. Everything
//! here is neutral; `arch` holds the instructions that differ.
#![no_std]
#![no_main]

#[path = "../src/abi.rs"]
mod abi;
#[cfg_attr(target_arch = "x86_64", path = "x86.rs")]
#[cfg_attr(target_arch = "aarch64", path = "arm.rs")]
mod arch;

use abi::*;
use arch::now;
use core::sync::atomic::{AtomicU64, Ordering::*};

pub enum Irq {
    Host,
    Peer,
    Flush,
    Alarm,
}

pub fn shared() -> &'static Shared {
    // SAFETY: the host maps and zeroes this for the machine's life.
    unsafe { &*(SHARED as *const Shared) }
}
fn word(address: u64) -> &'static AtomicU64 {
    // SAFETY: callers pass aligned addresses inside mapped guest memory.
    unsafe { &*(address as *const AtomicU64) }
}
fn add(counter: &AtomicU64) {
    counter.store(counter.load(Relaxed) + 1, Release);
}

/// Every interrupt lands here with interrupts off.
pub fn on_irq(kind: Irq) {
    let c = arch::me();
    match kind {
        Irq::Host => {
            let since = c.idle_since.load(Relaxed);
            let place = match c.raised_at.load(Relaxed).wrapping_sub(since) as i64 {
                _ if since == 0 => 0,
                after if after < 0 => 1,
                _ => 2,
            };
            add(&c.landed[place]);
            add(&c.taken);
        }
        Irq::Peer => add(&c.peer_irqs),
        Irq::Flush => flush_here(c),
        Irq::Alarm => c.alarm.store(now(), Release),
    }
}

/// A fault: the flush test expects them on its window; any other is fatal.
pub fn on_fault(vector: u64, code: u64, pc: u64, address: u64) {
    let c = arch::me();
    if address & !0xfff == WINDOW {
        add(&c.window_faults);
        // Interrupts may be off here, and the CPU that unmapped the page waits
        // for this one before it maps another: answer, or both wait forever.
        if shared().flush_want.load(Acquire) != c.flushed.load(Relaxed) {
            flush_here(c);
        }
        return;
    }
    for (slot, value) in c.out.iter().zip([vector, code, pc, address]) {
        slot.store(value, Relaxed);
    }
    arch::host(CALL_CRASH);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        on_fault(999, 0, 0, 0);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.start")]
pub extern "C" fn start(id: u64) -> ! {
    let c = &shared().cpu[id as usize];
    arch::init(c);
    loop {
        arch::host(CALL_DONE);
        let a: [u64; 6] = core::array::from_fn(|i| c.arg[i].load(Acquire));
        let mut t = Test { c, rng: now() | 1, samples: 0 };
        match c.cmd.load(Acquire) {
            CMD_EXITS => t.exits(a[0], a[1]),
            CMD_WAKE => t.wake(a[0], a[1] != 0),
            CMD_REQUEST => t.request(a[0], a[1], a[2] != 0, a[3]),
            CMD_RING => t.ring(a[0], a[1], a[2], a[3] != 0),
            CMD_FLUSH => t.flush(a[0], a[1], a[2], a[3], a[4] != 0),
            CMD_TARGET => t.flush_target(a[0], a[1]),
            CMD_ALARM => t.alarm(a[0], a[1], a[2] != 0),
            CMD_TOUCH => t.touch(a[0], a[1], a[2], a[3], a[4], a[5] != 0),
            CMD_CHURN => t.churn(a[0], a[1], a[2], a[3], a[4]),
            CMD_CLOCK => c.out[0].store(now(), Release),
            CMD_FACTS => arch::facts().iter().zip(&c.out).for_each(|(f, o)| o.store(*f, Release)),
            CMD_SPACES => t.spaces(a[0], a[1], a[2], a[3]),
            CMD_CODE => t.code(a[0], a[1], a[2]),
            CMD_RUN_CODE => t.run_code(a[0]),
            CMD_WATCH => t.watch(a[0], a[1], a[2] != 0),
            CMD_WORK => t.work(a[0]),
            CMD_IMAGE => t.image(a[0]),
            _ => on_fault(998, 0, 0, 0),
        }
    }
}

struct Test {
    c: &'static Slot,
    rng: u64,
    samples: u64,
}

fn spin(ticks: u64) {
    let from = now();
    while now().wrapping_sub(from) < ticks {
        core::hint::spin_loop();
    }
}
fn stopped() -> bool {
    shared().stop.load(Relaxed) != 0
}

impl Test {
    fn random(&mut self, below: u64) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        if below == 0 { 0 } else { self.rng % below }
    }
    fn sample(&mut self, ticks: u64) {
        if self.samples < SAMPLE_MAX {
            word(SAMPLES + (self.c.id * SAMPLE_MAX + self.samples) * 8).store(ticks, Relaxed);
            self.samples += 1;
        }
        self.c.out[7].store(self.samples, Release);
    }

    fn exits(&mut self, n: u64, kind: u64) {
        for _ in 0..n {
            let from = now();
            if kind == 0 {
                arch::host(CALL_NOP)
            } else {
                arch::kernel_exit()
            }
            self.sample(now() - from);
        }
    }

    /// Row 1. Work for a random time, answer what the host published, or idle.
    /// `broken` leaves interrupts on between the check and the idle
    /// instruction, which is the classic way to lose a wake.
    fn wake(&mut self, busy: u64, broken: bool) {
        let c = self.c;
        let mut seen = 0;
        while !stopped() {
            let want = c.want.load(Acquire);
            if want != seen {
                seen = want;
                c.seen.store(seen, Release);
            }
            let ticks = self.random(busy);
            c.idle_at.store(now() + ticks, Release); // the host aims for this
            spin(ticks);
            // Often linger between the check and the idle instruction, so that
            // many interrupts arrive in the only gap where one can be lost.
            let gap = self.random(busy / 2).saturating_sub(busy / 4);
            let nothing = || {
                let idle = c.want.load(SeqCst) == seen && !stopped();
                if idle {
                    spin(gap);
                }
                idle
            };
            arch::idle_while(c, nothing, broken);
        }
    }

    /// Row 2. Post a request, ring the bell, wait for the service thread.
    fn request(&mut self, n: u64, bell: u64, idle: bool, think: u64) {
        let c = self.c;
        for i in 1..=n {
            let ticks = think + self.random(think);
            spin(ticks);
            let from = now();
            c.post.store(i, SeqCst);
            match bell {
                0 => {} // the service thread is watching the word
                1 => arch::host(CALL_BELL),
                _ => arch::kernel_bell(),
            }
            while c.done.load(Acquire) != i {
                if idle {
                    let waiting = || c.done.load(SeqCst) != i;
                    let slept = || waiting() && (add(&c.out[0]), true).1;
                    arch::idle_while(c, slept, false);
                } else {
                    core::hint::spin_loop();
                }
            }
            let end = now();
            self.sample(end - from);
            // The way there; the way back is the rest.
            word(SAMPLES + ((c.id + 1) * SAMPLE_MAX + i - 1) * 8)
                .store(c.picked_up.load(Relaxed).wrapping_sub(from), Relaxed);
        }
    }

    /// Row 3. Pass a token round a ring of CPUs; the starter times each lap.
    fn ring(&mut self, n: u64, next: u64, mode: u64, starts: bool) {
        let (c, to) = (self.c, &shared().cpu[next as usize]);
        let before = c.peer_irqs.load(Relaxed);
        let arrived = |i| match mode {
            RING_RUNNING => c.peer_irqs.load(Acquire) - before == i,
            _ => c.token.load(SeqCst) == i,
        };
        let wait = |i| {
            while !arrived(i) {
                if mode == RING_SLEEP {
                    c.sleeping.store(1, SeqCst);
                    arch::idle_while(c, || !arrived(i), false);
                    c.sleeping.store(0, Relaxed);
                } else {
                    core::hint::spin_loop();
                }
            }
        };
        let pass = |i| {
            to.token.store(i, SeqCst);
            if mode == RING_RUNNING || (mode == RING_SLEEP && to.sleeping.load(SeqCst) != 0) {
                arch::interrupt(1 << next, Irq::Peer);
            }
        };
        shared().ready.fetch_add(1, SeqCst);
        while shared().stop.load(Acquire) == 0 {} // all start together
        for i in 1..=n {
            if starts {
                let from = now();
                pass(i);
                wait(i);
                self.sample(now() - from);
            } else {
                wait(i);
                pass(i);
            }
        }
    }

    /// Row 4, the CPU that changes the map: unmap, flush everyone (timed),
    /// and only then put the new frame there. `aim` starts each round just
    /// after the host has parked CPU 1.
    fn flush(&mut self, n: u64, how: u64, cpus: u64, gap: u64, aim: bool) {
        let s = shared();
        let others = || s.cpu[..cpus as usize].iter().filter(|o| o.id != self.c.id);
        let everyone = (1 << cpus) - 1 - (1 << self.c.id);
        // Idle CPUs look for a missed flush as they wake, and KVM flushes a
        // parked one that is marked before it runs it again.
        let skip = |o: &Slot| {
            let skip = how >= HOW_SKIP && (o.sleeping.load(SeqCst) != 0 || arch::parked(o, how == HOW_SKIP));
            self.c.out[1].store(self.c.out[1].load(Relaxed) + skip as u64, Relaxed);
            skip
        };
        while s.ready.load(Acquire) != cpus - 1 {}
        for g in 1..=n {
            if aim {
                while arch::parked(&s.cpu[1], false) {}
                while !arch::parked(&s.cpu[1], false) {}
            }
            let frame = FRAMES + (g & 1) * 4096;
            word(frame).store(g, Relaxed);
            word(WINDOW_PTE).store(0, SeqCst);
            let from = now();
            s.flush_want.store(g, SeqCst);
            let mask = others().filter(|&o| !skip(o)).fold(0, |mask, o| mask | 1 << o.id);
            match how {
                HOW_EACH => others().for_each(|o| arch::interrupt(1 << o.id, Irq::Flush)),
                HOW_NMI => arch::nmi(mask),
                HOW_HARDWARE => arch::flush_everywhere(WINDOW),
                HOW_WORD | HOW_NOBODY => {}
                _ if mask != 0 => arch::interrupt(mask, Irq::Flush),
                _ => {}
            }
            if how != HOW_NOBODY {
                arch::flush_local(WINDOW);
            }
            let answers = !matches!(how, HOW_HARDWARE | HOW_NOBODY);
            for o in others().filter(|o| answers && mask >> o.id & 1 != 0) {
                // Look again each time round: the host may park it meanwhile.
                while o.flushed.load(Acquire) != g && !skip(o) {
                    core::hint::spin_loop();
                }
            }
            let took = now() - from;
            arch::map_page(word(WINDOW_PTE), frame);
            s.published.store(g, SeqCst);
            self.sample(took);
            let ticks = gap + self.random(gap);
            spin(ticks);
            if how >= HOW_SKIP && g % 4 == 0 && !aim {
                arch::interrupt(everyone, Irq::Peer); // or idle CPUs never look
            }
        }
        s.stop.store(1, SeqCst);
        arch::interrupt(everyone, Irq::Peer);
    }

    fn flush_target(&mut self, mode: u64, section: u64) {
        let c = self.c;
        shared().ready.fetch_add(1, SeqCst);
        while !stopped() {
            match mode {
                AT_USER => arch::enter_user(c),
                AT_KERNEL_ON => look(c),
                AT_KERNEL_OFF => {
                    // Kernel work with interrupts off that touches no user page.
                    arch::irqs_off();
                    spin(section);
                    arch::irqs_on();
                    look(c);
                }
                AT_KERNEL_POLL => {
                    arch::irqs_off();
                    look(c);
                    if shared().flush_want.load(Acquire) != c.flushed.load(Relaxed) {
                        flush_here(c);
                    }
                }
                _ => {
                    look(c);
                    c.sleeping.store(1, SeqCst);
                    arch::idle_while(c, || !stopped(), false);
                    c.sleeping.store(0, SeqCst);
                    if shared().flush_want.load(SeqCst) != c.flushed.load(Relaxed) {
                        flush_here(c);
                    }
                }
            }
        }
        arch::irqs_on();
    }

    /// Set the CPU's own timer, idle or keep busy, and record how late it fired.
    fn alarm(&mut self, n: u64, longest: u64, busy: bool) {
        let c = self.c;
        let mut early = 0;
        for _ in 0..n {
            if stopped() {
                break;
            }
            let ticks = longest / 8 + self.random(longest * 7 / 8);
            c.alarm.store(0, Relaxed);
            let due = now() + ticks;
            arch::set_alarm(due);
            while busy && c.alarm.load(Acquire) == 0 {
                core::hint::spin_loop();
            }
            while c.alarm.load(Acquire) == 0 {
                arch::idle_while(c, || c.alarm.load(SeqCst) == 0, false);
            }
            let fired = c.alarm.load(Relaxed);
            early += (fired < due) as u64;
            self.sample(fired.saturating_sub(due));
        }
        c.out[0].store(early, Release);
    }

    /// Row 5. Write one word every `step` bytes of each selected 2 MiB block,
    /// timing the block. Fresh memory must hold zeros: the write itself fetches
    /// the old word, and the rest is checked untimed. `read_first` loads each
    /// word before writing it, which hypervisors may treat very differently.
    fn touch(&mut self, base: u64, len: u64, step: u64, tag: u64, parity: u64, read_first: bool) {
        let mut bad = 0;
        for block in blocks(base, len, parity) {
            let from = now();
            for page in (block..block + BLOCK).step_by(step as usize) {
                if read_first {
                    bad += (word(page).load(Relaxed) != 0) as u64;
                }
                bad += (word(page).swap(page ^ tag, Relaxed) != 0) as u64;
            }
            self.sample(now() - from);
            if step == 4096 {
                for at in (block..block + BLOCK).step_by(8) {
                    bad += (at & 0xfff != 0 && word(at).load(Relaxed) != 0) as u64;
                }
            }
        }
        self.c.out[0].store(bad, Release);
    }

    /// Verify the selected blocks, again and again until stopped (at least
    /// once), recording the longest any one block took: that is the stall.
    fn churn(&mut self, base: u64, len: u64, step: u64, tag: u64, parity: u64) {
        let (mut bad, mut worst, mut passes) = (0, 0, 0);
        while passes == 0 || !stopped() {
            for block in blocks(base, len, parity) {
                let from = now();
                for page in (block..block + BLOCK).step_by(step as usize) {
                    bad += (word(page).load(Relaxed) != page ^ tag) as u64;
                    word(page).store(page ^ tag, Relaxed);
                }
                worst = u64::max(worst, now() - from);
            }
            passes += 1;
        }
        for (slot, value) in self.c.out.iter().zip([bad, worst, passes]) {
            slot.store(value, Release);
        }
    }
}

impl Test {
    /// Switch among many address spaces that share few hardware ids, as a
    /// kernel must: hand ids out in turn, and when they run out flush them all
    /// and start again. Each space maps one address to its own tagged page, so
    /// a translation left from an id's last owner reads a wrong tag.
    fn spaces(&mut self, rounds: u64, spaces: u64, ids: u64, flush: u64) {
        // Per space: root, two tables, the page, and x86's extra top level.
        let at = |cpu: u64, k: u64| FLAT + cpu * 64 * BLOCK + k * 0x5000;
        let (me, tag) = (self.c.id, |k| self.c.id << 32 | (k + 1));
        for k in 0..spaces {
            let root = at(me, k);
            for i in 0..512 {
                word(root + i * 8).store(word(TABLES + i * 8).load(Relaxed), Relaxed);
            }
            word(root + (SPACE >> 30) * 8).store(arch::table(root + 0x1000), Relaxed);
            word(root + 0x1000).store(arch::table(root + 0x2000), Relaxed);
            word(root + 0x2000).store(arch::private_page(root + 0x3000), Relaxed);
            word(root + 0x4000).store(arch::table(root), Relaxed);
            // The page: its tag, then this space's id and that id's generation.
            for (i, value) in [tag(k), 0, 0].into_iter().enumerate() {
                word(root + 0x3000 + i as u64 * 8).store(value, SeqCst);
            }
        }
        let (mut next, mut generation, mut wrong) = (1, 1, 0);
        for _ in 0..rounds {
            let k = self.random(spaces);
            let root = at(me, k);
            let (id, born) = (word(root + 0x3008), word(root + 0x3010));
            if born.load(Relaxed) != generation {
                if next > ids {
                    (next, generation) = (1, generation + 1);
                    // Leave the old space first, or it could be cached again.
                    arch::switch_space(TABLES, 0);
                    arch::flush_ids(flush);
                }
                id.store(next, Relaxed);
                born.store(generation, Relaxed);
                next += 1;
            }
            arch::switch_space(root, id.load(Relaxed));
            wrong += (word(SPACE).load(Relaxed) != tag(k)) as u64;
        }
        arch::switch_space(TABLES, 0);
        arch::flush_ids(2);
        self.c.out[0].store(wrong, Relaxed);
        self.c.out[1].store(generation, Release);
    }

    /// Rewrite a function through one address, publish it, and run it through
    /// 16 others that differ in the bits an instruction cache may index by.
    fn code(&mut self, n: u64, how: u64, cpus: u64) {
        let (s, peer) = (shared(), &shared().cpu[1]);
        (0..16).for_each(|k| arch::map_code(word(WINDOW_PTE + 128 + k * 8), CODE));
        for g in 1..=n {
            word(CODE).store(function_returning(g & 0xffff), SeqCst);
            match how {
                0 => {}
                1 => arch::publish_code(CODE),
                2 => (0..16).for_each(|k| arch::publish_code(ALIAS + k * 4096)),
                _ => arch::publish_all_code(),
            }
            if cpus == 1 {
                self.run_all(g);
            } else {
                s.published.store(g, SeqCst);
                while peer.flushed.load(Acquire) != g {}
            }
        }
    }
    fn run_code(&mut self, n: u64) {
        for g in 1..=n {
            while shared().published.load(Acquire) != g {}
            self.run_all(g);
            self.c.flushed.store(g, Release);
        }
    }
    /// Read and run every page of a file the host mapped here, then try to
    /// write to it. Code that just appeared must be published like new code.
    fn image(&mut self, len: u64) {
        for block in (IMAGE..IMAGE + len).step_by(BLOCK as usize) {
            let from = now();
            for page in (block..block + BLOCK).step_by(4096) {
                if word(page).load(Relaxed) != page - IMAGE + 1 {
                    add(&self.c.out[0]);
                }
                arch::publish_code(page + IMAGE_CODE);
                // SAFETY: every page of the file holds a whole function here.
                let f: extern "C" fn() -> u32 = unsafe { core::mem::transmute(page + IMAGE_CODE) };
                if f() as u64 != (page - IMAGE) / 4096 & 0xffff {
                    add(&self.c.out[1]);
                }
            }
            self.sample(now() - from);
        }
        word(IMAGE).store(!0, SeqCst); // the host must refuse this
        self.c.out[2].store((word(IMAGE).load(SeqCst) != 1) as u64, Release);
    }
    fn run_all(&mut self, g: u64) {
        arch::forget_fetched_code();
        for k in 0..16 {
            // SAFETY: the code frame holds one whole function that returns.
            let f: extern "C" fn() -> u32 = unsafe { core::mem::transmute(ALIAS + k * 4096) };
            if f() as u64 != g & 0xffff {
                add(&self.c.out[0]);
            }
            add(&self.c.out[1]);
        }
    }
}

impl Test {
    /// Keep reading every page of a hole that the host takes away, refills and
    /// puts back. The host writes a number in each page before it publishes
    /// that number, so a lower one came from memory that was already gone.
    /// `polite` waits for the host's word first, as a real kernel would. If it
    /// doesn't, KVM may show it a page the host has emptied and not yet filled.
    fn watch(&mut self, base: u64, len: u64, polite: bool) {
        let c = self.c;
        while !stopped() {
            let newest = c.post.load(Acquire);
            if polite && newest == c.done.load(Relaxed) {
                core::hint::spin_loop();
                continue;
            }
            for page in (base..base + len).step_by(4096) {
                let value = word(page).load(Acquire);
                match value {
                    0 if newest != 0 && !polite => add(&c.out[2]),
                    _ if value < newest => add(&c.out[0]),
                    _ => {}
                }
                add(&c.out[1]);
            }
            c.done.store(newest, Release);
        }
    }

    /// Random reads and writes beside the holes, checked and timed 512 at a
    /// time. Every eighth lands within 16 pages of a hole's edge.
    fn work(&mut self, hole: u64) {
        let (c, mut wrong, mut worst, mut units) = (self.c, 0, 0, 0);
        let in_hole = |at: u64| at % STRETCH >= HOLE_AT && at % STRETCH < HOLE_AT + hole;
        let mine = |at: u64| word(FLAT + at + 64 * (c.id + 1));
        let tag = |at: u64| at | c.id << 48 | 1;
        (0..ARENA).step_by(4096).filter(|&at| !in_hole(at)).for_each(|at| mine(at).store(tag(at), Relaxed));
        shared().ready.fetch_add(1, SeqCst);
        while !stopped() {
            let from = now();
            for i in 0..512 {
                let mut at = self.random(ARENA / 4096) * 4096;
                let near = at / 4096 % 16 * 4096;
                match i % 16 {
                    0 => at = (at / STRETCH * STRETCH + HOLE_AT + hole + near) % ARENA,
                    8 => at = at / STRETCH * STRETCH + HOLE_AT - 4096 - near,
                    _ if in_hole(at) => at -= HOLE_AT,
                    _ => {}
                }
                wrong += (mine(at).swap(tag(at), Relaxed) != tag(at)) as u64;
            }
            let took = now() - from;
            worst = u64::max(worst, took);
            units += 1;
            self.sample(took);
        }
        for (slot, value) in c.out.iter().zip([wrong, worst, units]) {
            slot.store(value, Release);
        }
    }
}

/// Parity 0 or 1 selects every other 2 MiB block; 2 selects all of them.
fn blocks(base: u64, len: u64, parity: u64) -> impl Iterator<Item = u64> {
    let all = (base..base + len).step_by(BLOCK as usize);
    all.filter(move |b| parity == 2 || (b / BLOCK) & 1 == parity)
}

fn flush_here(c: &Slot) {
    let want = shared().flush_want.load(Acquire);
    arch::flush_local(WINDOW);
    c.flushed.store(want, Release);
}

/// Read the window. A value older than one already published before the read
/// came through a stale translation. Runs in user mode too.
#[inline(always)]
fn look(c: &Slot) {
    let newest = shared().published.load(Acquire);
    if newest != 0 {
        let value = word(WINDOW).load(Acquire);
        if value < newest {
            add(&c.out[1]);
            // How many separate unmaps were seen late.
            if c.out[2].swap(newest, Relaxed) != newest {
                add(&c.out[3]);
            }
        }
        add(&c.out[0]);
    }
}

pub extern "C" fn user_main(c: &Slot) -> ! {
    while !stopped() {
        look(c);
    }
    arch::leave_user()
}

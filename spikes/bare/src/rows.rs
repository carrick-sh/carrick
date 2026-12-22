//! The rows. Each prints one line; a control row breaks something on purpose
//! and must show the check catching it.
use crate::host::{self, now};
use crate::{Bench, abi::*};
use std::sync::atomic::{AtomicBool, Ordering::*};
use std::thread;
use std::time::{Duration, Instant};

/// Median, 99th percentile and worst case, in microseconds.
fn spread(b: &Bench, mut ticks: Vec<u64>) -> String {
    if ticks.is_empty() {
        return "n=0".into();
    }
    ticks.sort_unstable();
    let at = |per_mille: usize| ticks[(ticks.len() - 1) * per_mille / 1000] as f64 / b.vm.ticks_per_us as f64;
    format!("n={} p50={:.2}us p99={:.2}us max={:.2}us", ticks.len(), at(500), at(990), at(1000))
}
fn load() -> String {
    let mut load = [0f64; 1];
    // SAFETY: writes one value.
    unsafe { libc::getloadavg(load.as_mut_ptr(), 1) };
    format!("load={:.1}", load[0])
}
/// Counts what an operation costs besides time: returns to this process, and
/// exits the hypervisor counted itself, where it counts them.
struct Meter(u64, Option<u64>);
impl Meter {
    fn new(b: &Bench) -> Meter {
        Meter(b.exits(), b.vm.count("exits"))
    }
    fn per(&self, b: &Bench, n: u64) -> String {
        let each = |now: u64, then: u64| format!("{:.2}", (now - then) as f64 / n as f64);
        let inside = b.vm.count("exits").zip(self.1).map_or("?".into(), |(now, then)| each(now, then));
        format!("each: exits-to-host={} hypervisor-exits={inside}", each(b.exits(), self.0))
    }
}
fn random(state: &mut u64, below: u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state % below.max(1)
}
pub fn pause(ticks: u64) {
    let from = now();
    while now().wrapping_sub(from) < ticks {
        std::hint::spin_loop();
    }
}

#[derive(Clone, Copy, Default)]
struct Wake {
    /// How the host raises its interrupt.
    how: usize,
    /// The guest leaves interrupts on between its check and its idle.
    broken_idle: bool,
    /// How the host kicks a CPU: `KICKS`, then `BROKEN_KICKS`.
    kick: usize,
    /// Skip one interrupt, and one kick, in this many.
    drop_one_in: u64,
}
#[derive(Default)]
struct Pokes {
    raised: u64,
    kicked: u64,
    dropped: u64,
    /// The CPU never took the interrupt.
    lost_irqs: u64,
    /// It took the interrupt and went back to sleep with work waiting.
    lost_wakes: u64,
    lost_kicks: u64,
    irq: Vec<u64>,
    kick: Vec<u64>,
}
/// The guest works for up to this long before it idles: long enough for a host
/// thread that shares its core to notice the last wake and aim for the next.
const BUSY_US: u64 = 100;
const PATIENCE_US: u64 = 250_000;

/// Interrupt and kick one CPU at random moments, one of each at a time, and
/// require every single one to be answered.
fn poke(b: &Bench, cpu: usize, n: u64, w: Wake) -> Pokes {
    let (slot, ctl, us) = (b.slot(cpu), &b.ctl[cpu], b.vm.ticks_per_us);
    let mut p = Pokes::default();
    let mut rng = 0x9e37_79b9_7f4a_7c15 ^ (cpu as u64 + 1) << 32 | 1;
    let wait = |from: u64, done: &dyn Fn() -> bool| {
        let start = now();
        while !done() {
            // Keep the core at first: a yield under load costs whole
            // milliseconds, and the next raise would miss its moment.
            let waited = now() - start;
            if waited > 1000 * us {
                thread::yield_now();
                if waited > PATIENCE_US * us {
                    return None;
                }
            }
        }
        Some(now() - from)
    };
    let mut taken = slot.taken.load(SeqCst);
    while p.raised < n && p.lost_irqs + p.lost_wakes + p.lost_kicks < 10 {
        // Mostly around the moment the guest means to idle, sometimes long after.
        if random(&mut rng, 20) == 0 {
            pause(random(&mut rng, 400 * us));
        } else {
            let aim = slot.idle_at.load(SeqCst) + random(&mut rng, 40 * us) - 15 * us;
            pause(aim.saturating_sub(now()).min(BUSY_US * us));
        }
        // 0: an interrupt and kicks together, 1: only kicks, else an interrupt.
        let kind = random(&mut rng, 8);
        let (irq, kicks) = (kind != 1, if kind < 2 { 1 + random(&mut rng, 3) } else { 0 });
        let drop = w.drop_one_in != 0 && random(&mut rng, w.drop_one_in) == 0;
        p.dropped += drop as u64;
        let want = slot.want.load(SeqCst) + irq as u64;
        let raised_at = now();
        if irq {
            p.raised += 1;
            taken += 1;
            slot.raised_at.store(raised_at, SeqCst);
            slot.want.store(want, SeqCst);
            if !drop {
                b.vm.raise(cpu, w.how);
            }
        }
        // A second kick straight after the first finds the CPU's thread
        // outside the hypervisor, or just going back in.
        for i in 0..kicks {
            p.kicked += 1;
            pause(random(&mut rng, 2 * us));
            let from = now();
            ctl.kick_want.fetch_add(1, SeqCst);
            if !(drop && i == 0 && !irq) {
                b.vm.kick(cpu);
            }
            let kicked = || ctl.kick_seen.load(SeqCst) == ctl.kick_want.load(SeqCst);
            match wait(from, &kicked) {
                Some(ticks) => p.kick.push(ticks),
                None => {
                    p.lost_kicks += 1;
                    b.vm.kick(cpu);
                    while !kicked() {}
                }
            }
        }
        if irq {
            let took = || slot.taken.load(SeqCst) == taken;
            match wait(raised_at, &|| took() && slot.seen.load(SeqCst) == want) {
                Some(ticks) if kicks == 0 => p.irq.push(ticks),
                Some(_) => {}
                None => {
                    if took() {
                        p.lost_wakes += 1
                    } else {
                        p.lost_irqs += 1
                    }
                    while slot.seen.load(SeqCst) != want {
                        b.vm.raise(cpu, 0);
                        thread::sleep(Duration::from_millis(2));
                    }
                    thread::sleep(Duration::from_millis(20));
                    taken = slot.taken.load(SeqCst);
                }
            }
        }
    }
    p
}

fn wake(b: &Bench, name: &str, cpus: usize, total: u64, w: Wake) {
    host::set_kick(w.kick);
    let kick = host::KICKS.iter().chain(host::BROKEN_KICKS).nth(w.kick).unwrap();
    b.limit(name, 60 + total / 10_000);
    b.reset();
    // Hold each kicked CPU outside the hypervisor for a moment, as real work
    // would: that is where a kick is easiest to lose.
    b.ctl.iter().for_each(|c| c.linger.store(3 * b.vm.ticks_per_us, SeqCst));
    (0..cpus).for_each(|c| b.start(c, CMD_WAKE, &[BUSY_US * b.vm.ticks_per_us, w.broken_idle as u64]));
    let mut all = Pokes::default();
    let (start, meter) = (Instant::now(), Meter::new(b));
    thread::scope(|s| {
        let pokers: Vec<_> = (0..cpus).map(|c| s.spawn(move || poke(b, c, total / cpus as u64, w))).collect();
        for p in pokers.into_iter().map(|p| p.join().unwrap()) {
            all.raised += p.raised;
            all.kicked += p.kicked;
            all.dropped += p.dropped;
            all.lost_irqs += p.lost_irqs;
            all.lost_wakes += p.lost_wakes;
            all.lost_kicks += p.lost_kicks;
            all.irq.extend(p.irq);
            all.kick.extend(p.kick);
        }
    });
    let landed: Vec<u64> = (0..3).map(|i| (0..cpus).map(|c| b.slot(c).landed[i].load(SeqCst)).sum()).collect();
    b.stop(0..cpus);
    b.ctl.iter().for_each(|c| c.linger.store(0, SeqCst));
    println!(
        "ROW {name} cpus={cpus} raise={} kick={kick} raised={} kicked={} dropped_on_purpose={} LOST irqs={} wakes={} kicks={} \
         found-cpu[busy,going-idle,idle]={landed:?} wake[{}] kick[{}] {} in={:.1}s {}",
        host::RAISES[w.how],
        all.raised,
        all.kicked,
        all.dropped,
        all.lost_irqs,
        all.lost_wakes,
        all.lost_kicks,
        spread(b, all.irq),
        spread(b, all.kick),
        meter.per(b, all.raised),
        start.elapsed().as_secs_f64(),
        load()
    );
}

/// The host and the guest must read one clock, or the one-way times are noise.
fn clock(b: &Bench) {
    b.limit("clock", 10);
    b.reset();
    let before = now();
    b.start(0, CMD_CLOCK, &[]);
    b.join(0..1);
    let (guest, after) = (b.slot(0).out[0].load(SeqCst), now());
    let ok = before < guest && guest < after;
    println!(
        "ROW clock guest-between-host-reads={ok} window={:.0}us",
        (after - before) as f64 / b.vm.ticks_per_us as f64
    );
}

fn exits(b: &Bench) {
    for (kind, name) in [(0, "exit-to-host-thread"), (1, "exit-inside-hypervisor")] {
        b.limit(name, 20);
        b.reset();
        b.start(0, CMD_EXITS, &[100_000, kind]);
        b.join(0..1);
        println!("ROW {name} [{}] {}", spread(b, b.samples(0)), load());
    }
}

/// How the guest rings, how the service thread waits, how the guest waits.
fn request(b: &'static Bench, setting: usize, bell: u64, park: bool, idle: bool, think_us: u64, n: u64) {
    let how = ["watch-memory", "exit-then-hand-off", "hypervisor-signals-eventfd"][bell as usize];
    let name = format!(
        "request bell={how} server={} guest={} think={think_us}us",
        if park { "sleeps" } else { "spins" },
        if idle { "idles" } else { "spins" }
    );
    b.limit(&name, 60);
    b.reset();
    let slot = b.slot(0);
    let server = thread::spawn(move || {
        host::schedule_me(&b.vm, setting);
        for i in 1..=n {
            while slot.post.load(SeqCst) < i {
                match (park, bell) {
                    (false, _) => std::hint::spin_loop(),
                    (true, 2) => b.vm.wait_bell(),
                    _ => thread::park(),
                }
            }
            slot.picked_up.store(now(), SeqCst);
            slot.done.store(i, SeqCst);
            if idle {
                b.vm.raise(0, 0);
            }
        }
    });
    *b.server.lock().unwrap() = Some(server.thread().clone());
    let meter = Meter::new(b);
    b.start(0, CMD_REQUEST, &[n, bell, idle as u64, think_us * b.vm.ticks_per_us]);
    server.join().unwrap();
    b.join(0..1);
    println!(
        "ROW {name} round-trip[{}] way-there[{}] guest-slept={:.0}% {} {}",
        spread(b, b.samples(0)),
        spread(b, b.column(1, n)),
        slot.out[0].load(SeqCst) as f64 * 100.0 / n as f64,
        meter.per(b, n),
        load()
    );
}

fn ring(b: &Bench, cpus: usize, mode: u64, n: u64) {
    let how = ["sleeping", "polling-memory", "interrupt-while-running"][mode as usize];
    let name = format!("cpu-wakes-cpu target={how} cpus={cpus}");
    b.limit(&name, 60);
    b.reset();
    let meter = Meter::new(b);
    let next = |c| ((c + 1) % cpus) as u64;
    (0..cpus).for_each(|c| b.start(c, CMD_RING, &[n, next(c), mode, (c == 0) as u64]));
    while b.shared().ready.load(SeqCst) != cpus as u64 {}
    b.shared().stop.store(1, SeqCst);
    b.join(0..cpus);
    let hops: Vec<u64> = b.samples(0).iter().map(|lap| lap / cpus as u64).collect();
    println!("ROW {name} per-hop[{}] {} {}", spread(b, hops), meter.per(b, n * cpus as u64), load());
}

fn flush(b: &Bench, cpus: usize, how: u64, mode: u64, section_us: u64, n: u64) {
    let hows = [
        "one-interrupt-to-all",
        "interrupt-each",
        "nmi",
        "cpus-poll-a-word",
        "hardware-broadcast",
        "CONTROL-tell-nobody",
        "one-interrupt-skip-parked-and-idle",
        "CONTROL-skip-parked-tell-nobody",
    ];
    let modes = ["user", "kernel-irqs-on", "kernel-irqs-off", "kernel-polls", "idle"];
    let section = if mode == AT_KERNEL_OFF { format!("({section_us}us)") } else { String::new() };
    let name = format!("flush {} others-in={}{section} cpus={cpus}", hows[how as usize], modes[mode as usize]);
    b.limit(&name, 60);
    b.reset();
    let (us, meter) = (b.vm.ticks_per_us, Meter::new(b));
    (1..cpus).for_each(|c| b.start(c, CMD_TARGET, &[mode, section_us * us]));
    b.start(0, CMD_FLUSH, &[n, how, cpus as u64, 10 * us, 0]);
    b.join(0..1);
    b.stop(1..cpus);
    let sum = |f: &dyn Fn(&Slot) -> u64| (1..cpus).map(|c| f(b.slot(c))).sum::<u64>();
    println!(
        "ROW {name} [{}] LATE unmaps seen={} looks={} faults={} skipped={} {} {}",
        spread(b, b.samples(0)),
        sum(&|s| s.out[1].load(SeqCst)),
        sum(&|s| s.out[0].load(SeqCst)),
        sum(&|s| s.window_faults.load(SeqCst)),
        b.slot(0).out[1].load(SeqCst),
        meter.per(b, n),
        load()
    );
}

fn alarm(b: &Bench, cpus: usize, longest_us: u64, n: u64) {
    let name = format!("alarm cpus={cpus} longest={longest_us}us");
    b.limit(&name, 60);
    b.reset();
    (0..cpus).for_each(|c| b.start(c, CMD_ALARM, &[n, longest_us * b.vm.ticks_per_us, 0]));
    b.join(0..cpus);
    let early: u64 = (0..cpus).map(|c| b.slot(c).out[0].load(SeqCst)).sum();
    let late = (0..cpus).flat_map(|c| b.samples(c)).collect();
    println!("ROW {name} late-by[{}] fired-early={early} {}", spread(b, late), load());
}

/// Does KVM flush a CPU that it parked, when asked? CPU 0 waits until the host
/// has just parked CPU 1, unmaps a page CPU 1 was reading, and asks no CPU
/// anything. The control doesn't ask KVM either, so CPU 1 may read the old page.
fn parked(b: &Bench, how: u64, n: u64) {
    let name =
        format!("flush-parked {}", if how == HOW_SKIP { "KVM-asked-to-flush-it" } else { "CONTROL-KVM-not-asked" });
    b.limit(&name, 60);
    b.reset();
    let (done, start) = (AtomicBool::new(false), Instant::now());
    thread::scope(|s| {
        s.spawn(|| host::share_a_core(&b.vm, &done));
        b.start(1, CMD_TARGET, &[AT_KERNEL_ON, 0]);
        b.start(0, CMD_FLUSH, &[n, how, 2, 10 * b.vm.ticks_per_us, 1]);
        b.join(0..1);
        done.store(true, SeqCst);
    });
    b.stop(1..2);
    let out = |cpu: usize, i: usize| b.slot(cpu).out[i].load(SeqCst);
    println!(
        "ROW {name} unmaps-while-parked={n} SEEN LATE={} (late reads={} of {}) skipped={} in={:.1}s {}",
        out(1, 3),
        out(1, 1),
        out(1, 0),
        out(0, 1),
        start.elapsed().as_secs_f64(),
        load()
    );
}

/// Another program on this machine: one busy thread for each core, and one
/// that sleeps a millisecond at a time. Prints how both fared.
pub fn neighbour(ms: u64) {
    let (stop, cores) = (AtomicBool::new(false), thread::available_parallelism().unwrap().get());
    let (units, mut late) = thread::scope(|s| {
        let work = || {
            let (mut state, mut units) = (1, 0u64);
            while !stop.load(Relaxed) {
                (0..1000).for_each(|_| _ = std::hint::black_box(random(&mut state, 7)));
                units += 1;
            }
            units
        };
        let busy: Vec<_> = (0..cores).map(|_| s.spawn(work)).collect();
        let sleeper = s.spawn(|| {
            let (mut late, nap) = (Vec::new(), Duration::from_millis(1));
            while !stop.load(Relaxed) {
                let from = Instant::now();
                thread::sleep(nap);
                late.push((from.elapsed() - nap).as_micros() as u64);
            }
            late
        });
        thread::sleep(Duration::from_millis(ms));
        stop.store(true, SeqCst);
        (busy.into_iter().map(|b| b.join().unwrap()).sum::<u64>(), sleeper.join().unwrap())
    });
    late.sort_unstable();
    let at = |per_mille: usize| late[(late.len() - 1) * per_mille / 1000];
    let speed = units as f64 / ms as f64;
    print!(
        "work/ms={speed:.0} 1ms-sleep-late-by[n={} p50={}us p99={}us max={}us]",
        late.len(),
        at(500),
        at(990),
        at(1000)
    );
}

/// What the guest does to such a program, and the program to the guest's
/// alarms. `busy` is None while the guest is parked.
fn neighbours(b: &Bench, setting: usize, busy: Option<bool>) {
    let doing = match busy {
        None => "stopped",
        Some(false) => "idle-between-alarms",
        Some(true) => "busy-between-alarms",
    };
    let name = format!("neighbour {} guest={}x-{doing}", host::SETTINGS[setting], b.cpus);
    b.limit(&name, 20);
    b.reset();
    if let Some(busy) = busy {
        (0..b.cpus).for_each(|c| b.start(c, CMD_ALARM, &[u64::MAX, 2000 * b.vm.ticks_per_us, busy as u64]));
    }
    let me = std::env::current_exe().unwrap();
    let out = std::process::Command::new(me).args(["--neighbour", "1000"]).output().unwrap();
    b.stop(0..if busy.is_some() { b.cpus } else { 0 });
    let late = if busy.is_some() { (0..b.cpus).flat_map(|c| b.samples(c)).collect() } else { vec![] };
    println!(
        "ROW {name} {} guest-alarms-late-by[{}] {}",
        String::from_utf8_lossy(&out.stdout),
        spread(b, late),
        load()
    );
}

fn facts(b: &Bench) {
    b.limit("facts", 10);
    b.reset();
    b.start(0, CMD_FACTS, &[]);
    b.join(0..1);
    let out: Vec<u64> = b.slot(0).out.iter().map(|w| w.load(SeqCst)).collect();
    println!("ROW facts {}", host::explain(&out));
}

/// 300 address spaces on each CPU, whose ids are its own.
fn spaces(b: &Bench, cpus: usize, ids: u64, flush: u64, rounds: u64) {
    let name = format!("address-spaces cpus={cpus} spaces=300 ids={ids} flush-on-reuse={}", FLUSH_IDS[flush as usize]);
    b.limit(&name, 60);
    b.reset();
    (0..cpus).for_each(|c| b.start(c, CMD_SPACES, &[rounds, 300, ids, flush]));
    b.join(0..cpus);
    let sum = |i: usize| (0..cpus).map(|c| b.slot(c).out[i].load(SeqCst)).sum::<u64>();
    println!(
        "ROW {name} switches={} STALE reads={} id-generations={} {}",
        rounds * cpus as u64,
        sum(0),
        sum(1),
        load()
    );
}

fn code(b: &Bench, cpus: usize, how: u64, n: u64) {
    let whose = if cpus == 1 { "the-same-cpu" } else { "another-cpu" };
    let name = format!("rewrite-code invalidate={} then-run-on={whose}", PUBLISH[how as usize]);
    b.limit(&name, 60);
    b.reset();
    b.start(0, CMD_CODE, &[n, how, cpus as u64]);
    if cpus == 2 {
        b.start(1, CMD_RUN_CODE, &[n]);
    }
    b.join(0..cpus);
    let sum = |i: usize| (0..cpus).map(|c| b.slot(c).out[i].load(SeqCst)).sum::<u64>();
    println!("ROW {name} addresses=16 runs={} STALE runs={} {}", sum(1), sum(0), load());
}

/// What Linux says of the mapping at `at`: how much of it this process has, and
/// how much of that is its own copy.
fn copied(at: u64) -> String {
    let Ok(maps) = std::fs::read_to_string("/proc/self/smaps") else { return "?".into() };
    let mut lines = maps.lines().skip_while(|l| !l.starts_with(&format!("{at:x}-")));
    let mut size = |name: &str| {
        lines.find(|l| l.starts_with(name)).map_or("?".into(), |l| l[name.len()..].trim().replace(' ', ""))
    };
    let resident = size("Rss:");
    format!("{}-of-{resident}", size("Anonymous:"))
}

const GIB: f64 = (1u64 << 30) as f64;
/// Map a host file straight into the guest, then read it and run it there.
fn image(b: &Bench) {
    b.limit("image-file", 30);
    b.reset();
    let path = std::env::temp_dir().join(format!("bare-image-{}", std::process::id()));
    let mut words = vec![0u64; IMAGE_LEN as usize / 8];
    for (i, page) in words.chunks_mut(512).enumerate() {
        page[0] = i as u64 * 4096 + 1;
        page[IMAGE_CODE as usize / 8] = function_returning(i as u64 & 0xffff);
    }
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    std::fs::write(&path, bytes).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    // Private, because HVF refuses memory that could never be written, and on
    // macOS that is what a shared mapping of a read-only file is. Nobody writes
    // it, so it is the file's own pages all the same: `copied` shows that.
    // SAFETY: a new read-only mapping of a file nobody else can open.
    let at = unsafe {
        use std::os::fd::AsRawFd;
        libc::mmap(std::ptr::null_mut(), IMAGE_LEN as usize, libc::PROT_READ, libc::MAP_PRIVATE, file.as_raw_fd(), 0)
    };
    assert_ne!(at, libc::MAP_FAILED);
    if let Err(why) = b.vm.map_image(at.cast()) {
        return println!("ROW image-file REFUSED: {why}");
    }
    let meter = Meter::new(b);
    for pass in ["first", "second"] {
        b.reset();
        let refused = b.ctl[0].refused.load(SeqCst);
        b.start(0, CMD_IMAGE, &[IMAGE_LEN]);
        b.join(0..1);
        let out = |i: usize| b.slot(0).out[i].load(SeqCst);
        println!(
            "ROW image-file pass={pass} pages={} WRONG words={} runs={} writes-refused={} file-changed={} \
             copied={} read-and-run-2MiB[{}] {} {}",
            IMAGE_LEN / 4096,
            out(0),
            out(1),
            b.ctl[0].refused.load(SeqCst) - refused,
            out(2) != 0,
            copied(at as u64),
            spread(b, b.samples(0)),
            meter.per(b, 1),
            load()
        );
    }
}

/// Two CPUs' worth of tags: what the first and second owner of a block write.
const FIRST: u64 = 0x1111_0000_0000_0000;
const SECOND: u64 = 0x2222_0000_0000_0000;

/// Take a block back from the guest and put empty memory in its place. A CPU
/// that touches it meanwhile waits for this lock.
fn give_back(b: &Bench, offset: u64, len: u64, how: usize) {
    let _held = b.remapping.write().unwrap();
    host::take(&b.vm, offset, len, how);
    host::put(&b.vm, offset, len, how);
}

/// Give memory back again and again while other CPUs work right beside it.
/// Each caller has its own block and its own guest CPU reading that block.
/// `polite`: that CPU waits for the host's answer before it touches the block.
fn live(b: &Bench, control: bool, len: u64, callers: usize, workers: usize, polite: bool) {
    let guest = if polite { "waits-for-the-answer" } else { "never-stops-touching" };
    // The control replaces the host's memory behind the hypervisor's back.
    let how = host::CONTROL_TAKE.filter(|_| control).unwrap_or(host::SURE);
    let fill = !control || how != host::SURE;
    let name = format!(
        "give-back-live {}{} size={}KiB callers={callers} guest={guest}",
        if control { "CONTROL-" } else { "" },
        host::GIVE_BACKS[how],
        len >> 10
    );
    b.limit(&name, 30);
    host::fresh(&b.vm, host::SURE);
    let (mut calls, mut refills) = (Vec::new(), Vec::new());
    let (mut stale, mut looks, mut empty, mut wrong, mut unmapped) = (0, 0, 0, 0, 0);
    // The other CPUs' work: how much, how long, and each piece's time; first
    // while nothing happens, then while memory comes and goes.
    let mut work = [(0, 0.0, Vec::new()), (0, 0.0, Vec::new())];
    let all = callers + workers;
    for during in [false, true, false, true] {
        b.reset();
        (callers..all).for_each(|c| b.start(c, CMD_WORK, &[len]));
        while b.shared().ready.load(SeqCst) != workers as u64 {}
        let block = |c: usize| c as u64 * STRETCH + HOLE_AT;
        (0..callers).for_each(|c| b.start(c, CMD_WATCH, &[FLAT + block(c), len, polite as u64]));
        let before: u64 = b.ctl.iter().map(|c| c.unmapped.load(SeqCst)).sum();
        let (from, time) = (Instant::now(), Duration::from_millis(400));
        let cycle = |c: usize| {
            let (slot, mut calls) = (b.slot(c), Vec::new());
            while from.elapsed() < time {
                let g = calls.len() as u64 + 1;
                let held = b.remapping.write().unwrap();
                let start = now();
                host::take(&b.vm, block(c), len, how);
                let taken = now() - start;
                for page in (0..len).step_by(4096).filter(|_| fill) {
                    // SAFETY: inside the flat mapping, page aligned; the guest
                    // reads this word with an atomic load.
                    unsafe { b.vm.flat.add((block(c) + page) as usize).cast::<u64>().write_volatile(g) }
                }
                let filled = now() - start - taken;
                let start = now();
                host::put(&b.vm, block(c), len, how);
                calls.push((taken + now() - start, filled));
                drop(held);
                slot.post.store(g, SeqCst);
                while slot.done.load(SeqCst) != g {
                    std::hint::spin_loop();
                }
            }
            calls
        };
        if during {
            thread::scope(|s| {
                let hosts: Vec<_> = (0..callers).map(|c| s.spawn(move || cycle(c))).collect();
                for (call, refill) in hosts.into_iter().flat_map(|h| h.join().unwrap()) {
                    calls.push(call);
                    refills.push(refill);
                }
            });
        } else {
            thread::sleep(time);
        }
        let took = from.elapsed().as_secs_f64();
        b.stop(0..all);
        let sum = |cpus: std::ops::Range<usize>, i: usize| cpus.map(|c| b.slot(c).out[i].load(SeqCst)).sum::<u64>();
        let (units, seconds, each) = &mut work[during as usize];
        *units += sum(callers..all, 2);
        *seconds += took;
        each.extend((callers..all).flat_map(|c| b.samples(c)));
        wrong += sum(callers..all, 0);
        stale += sum(0..callers, 0);
        looks += sum(0..callers, 1);
        empty += sum(0..callers, 2);
        unmapped += b.ctl.iter().map(|c| c.unmapped.load(SeqCst)).sum::<u64>() - before;
    }
    let [(calm, calm_for, calm_each), (during, during_for, during_each)] = work;
    println!(
        "ROW {name} call[{}] refill-by-host[{}] STALE reads={stale} of {looks} empty={empty} waited-for-the-host={unmapped} \
         others={workers}: LOST words={wrong} speed={:.1}% 512-accesses calm[{}] during[{}] {}",
        spread(b, calls),
        spread(b, refills),
        during as f64 / during_for * 100.0 / (calm as f64 / calm_for),
        spread(b, calm_each),
        spread(b, during_each),
        load()
    );
}

fn memory(b: &Bench, how: usize, control: bool) {
    let way = host::GIVE_BACKS[how];
    let len = if control || way.contains("4KiB") { 1 << 30 } else { b.vm.flat_len };
    let name = if control { "memory CONTROL".into() } else { format!("memory give-back={way}") };
    b.limit(&name, 100);
    let share = len / 4;
    let gib = |bytes: u64| bytes as f64 / GIB;
    let bad = |cpus: std::ops::Range<usize>| cpus.map(|c| b.slot(c).out[0].load(SeqCst)).sum::<u64>();
    host::fresh(&b.vm, how);
    let (faults, meter) = (b.vm.count("pf_taken"), Meter::new(b));
    let empty = host::resident();

    b.reset();
    (0..4).for_each(|c| b.start(c as usize, CMD_TOUCH, &[FLAT + c * share, share, 4096, FIRST, 2, 0]));
    b.join(0..4);
    let dense = (0..4).flat_map(|c| b.samples(c)).collect();
    let (nonzero, full) = (bad(0..4), host::resident());
    println!(
        "ROW {name} step=dense-touch bytes={:.0}GiB per-2MiB[{}] {} hypervisor-faults={:?} resident={:.2}GiB nonzero-words={nonzero} {}",
        gib(len),
        spread(b, dense),
        meter.per(b, len / BLOCK),
        b.vm.count("pf_taken").zip(faults).map(|(now, then)| now - then),
        gib(full - empty.min(full)),
        load()
    );

    // Three CPUs keep checking the even blocks; the odd ones go back.
    b.reset();
    let third = len / BLOCK / 3 * BLOCK;
    let churn = |stop| {
        b.reset();
        b.shared().stop.store(stop, SeqCst);
        (0..3).for_each(|c| {
            b.start(
                c as usize + 1,
                CMD_CHURN,
                &[FLAT + c * third, if c == 2 { len - 2 * third } else { third }, 4096, FIRST, 0],
            );
        });
    };
    let worst = || (1..4).map(|c| b.slot(c).out[1].load(SeqCst)).max().unwrap() as f64 / b.vm.ticks_per_us as f64;
    churn(1);
    b.join(1..4);
    let calm = worst();
    churn(0);
    let (from, mut each) = (Instant::now(), Vec::new());
    for block in (BLOCK..len).step_by(2 * BLOCK as usize) {
        if control && block == 5 * BLOCK {
            continue; // control: this block keeps its old bytes
        }
        let at = now();
        give_back(b, block, BLOCK, how);
        each.push(now() - at);
    }
    if control {
        give_back(b, 8 * BLOCK, BLOCK, how); // control: still in use
    }
    let took = from.elapsed();
    let half = full - empty.min(full);
    let returned = || full.saturating_sub(host::resident());
    while returned() < half / 2 * 95 / 100 && from.elapsed() < Duration::from_secs(3) {
        thread::sleep(Duration::from_millis(1));
    }
    let (after, back) = (from.elapsed(), returned());
    b.stop(1..4);
    println!(
        "ROW {name} step=give-back-half per-2MiB[{}] calls={:.0}ms returned={:.2}GiB after={:.0}ms \
         others: lost-words={} worst-block={:.0}us (calm {calm:.0}us) {}",
        spread(b, each),
        took.as_secs_f64() * 1e3,
        gib(back),
        after.as_secs_f64() * 1e3,
        bad(1..4),
        worst(),
        load()
    );

    churn(0);
    b.start(0, CMD_TOUCH, &[FLAT, len, 4096, SECOND, 1, 0]);
    b.join(0..1);
    let again = b.samples(0);
    b.stop(1..4);
    let (stale, lost) = (bad(0..1), bad(1..4));
    b.reset();
    b.shared().stop.store(1, SeqCst);
    b.start(0, CMD_CHURN, &[FLAT, len, 4096, SECOND, 1]);
    b.join(0..1);
    println!(
        "ROW {name} step=touch-again per-2MiB[{}] STALE words={stale} LOST words={} resident={:.2}GiB {}",
        spread(b, again),
        lost + bad(0..1),
        gib(host::resident() - empty),
        load()
    );
    if control {
        return;
    }

    for cpus in [1, 4] {
        host::fresh(&b.vm, how);
        b.reset();
        let share = BLOCK;
        (0..cpus).for_each(|c| b.start(c as usize, CMD_TOUCH, &[FLAT + c * share, share, 4096, FIRST, 2, 1]));
        b.join(0..cpus as usize);
        let each = (0..cpus as usize).flat_map(|c| b.samples(c)).collect();
        println!("ROW {name} step=read-each-page-then-write cpus={cpus} per-2MiB[{}] {}", spread(b, each), load());
    }
    host::fresh(&b.vm, how);
    let empty = host::resident();
    b.reset();
    b.start(0, CMD_TOUCH, &[FLAT, len, BLOCK, FIRST, 2, 0]);
    b.join(0..1);
    println!(
        "ROW {name} step=sparse-touch one-word-per-2MiB[{}] resident={:.2}GiB for {:.1}MiB of pages {}",
        spread(b, b.samples(0)),
        gib(host::resident().saturating_sub(empty)),
        (len / BLOCK) as f64 * 4096.0 / (1 << 20) as f64,
        load()
    );
    host::fresh(&b.vm, how);
}

pub fn all(b: &'static Bench, only: &str, percent: u64, one_setting: Option<usize>) {
    let want = |group: &str| only.is_empty() || only.split(',').any(|o| o == group);
    let some = |n: u64| (n * percent / 100).max(200);
    println!("ROW machine {} cpus={} ticks/us={} {}", host::describe(), b.cpus, b.vm.ticks_per_us, load());
    if want("facts") {
        facts(b);
        for (cpus, ids, flush) in [(1, 300, 0), (1, 255, 0), (1, 255, 1), (b.cpus, 255, 1), (b.cpus, 255, 2)] {
            spaces(b, cpus, ids, flush, some(2_000_000));
        }
        for cpus in [1, 2] {
            (0..PUBLISH.len() as u64).for_each(|how| code(b, cpus, how, some(20_000)));
        }
    }
    clock(b);
    if want("exits") {
        exits(b);
    }
    if want("control") {
        wake(b, "wake CONTROL-drop-some", 4, 40_000, Wake { drop_one_in: 2000, ..Wake::default() });
        wake(b, "wake CONTROL-irqs-on-before-idle", 4, 200_000, Wake { broken_idle: true, ..Wake::default() });
        for kick in (0..host::BROKEN_KICKS.len()).map(|i| host::KICKS.len() + i) {
            wake(b, "wake CONTROL-broken-kick", 4, 200_000, Wake { kick, ..Wake::default() });
        }
    }
    for (setting, name) in host::SETTINGS.iter().enumerate().filter(|(i, _)| one_setting.is_none_or(|s| s == *i)) {
        b.vm.set(setting);
        // Wakes compare the plain schedule with the strongest one only.
        let ends = one_setting.is_some() || setting == 0 || setting == host::SETTINGS.len() - 1;
        let want = |group: &str| want(group) && (ends || group == "alarm");
        if ["wake", "request", "ring", "alarm"].iter().any(|g| want(g)) {
            println!("ROW setting {name}");
        }
        if want("wake") {
            for how in 0..host::RAISES.len() {
                wake(b, "wake", 4, some(1_000_000), Wake { how, ..Wake::default() });
            }
            for kick in 0..host::KICKS.len() {
                wake(b, "wake", b.cpus, some(1_000_000), Wake { kick, ..Wake::default() });
            }
        }
        if want("request") {
            for &(bell, park, idle) in host::REQUESTS {
                request(b, setting, bell, park, idle, 20, some(20_000));
            }
            // Far apart: every thread involved has gone to sleep by then.
            for &(bell, park, idle) in host::REQUESTS.iter().filter(|r| r.1) {
                request(b, setting, bell, park, idle, 1000, some(1000));
            }
        }
        if want("ring") {
            for cpus in [2, 4] {
                (RING_SLEEP..=RING_RUNNING).for_each(|mode| ring(b, cpus, mode, some(20_000)));
            }
        }
        if want("alarm") {
            alarm(b, 1, 100, some(5000));
            alarm(b, 1, 2000, some(1000));
            alarm(b, 4, 2000, some(1000));
        }
    }
    b.vm.set(0);
    if want("flush") {
        let n = some(3000);
        // Skipping takes so little time that a parked CPU wouldn't run again
        // before the row ended, and a missed flush would go unseen.
        let rounds = |how, cpus| if how >= HOW_SKIP && cpus > 8 { 50 * n } else { n };
        flush(b, 2, HOW_NOBODY, AT_USER, 0, n);
        flush(b, 2, HOW_NOBODY, AT_KERNEL_ON, 0, n);
        if cfg!(target_os = "linux") && b.cpus > 8 {
            flush(b, b.cpus, HOW_SKIP_UNMARKED, AT_USER, 0, rounds(HOW_SKIP, b.cpus));
        }
        for cpus in [2, 4, 8, 16].into_iter().filter(|&c| c <= b.cpus) {
            host::FLUSHES.iter().for_each(|&(how, mode, us)| flush(b, cpus, how, mode, us, rounds(how, cpus)));
        }
    }
    if want("parked") && cfg!(target_os = "linux") {
        parked(b, HOW_SKIP_UNMARKED, some(3000));
        parked(b, HOW_SKIP, some(3000));
    }
    if want("neighbours") {
        neighbours(b, 0, None);
        for setting in 0..host::SETTINGS.len() {
            b.vm.set(setting);
            neighbours(b, setting, Some(false));
            neighbours(b, setting, Some(true));
        }
        neighbours(b, 0, None);
    }
    if want("image") {
        image(b);
    }
    if want("live") {
        let (one, two, large) = (16 << 10, BLOCK, HOLE_AT);
        live(b, true, two, 1, 3, true);
        for (len, callers, workers, polite) in [
            (one, 1, 3, true),
            (two, 1, 3, true),
            (large, 1, 3, true),
            (two, 1, 7, true),
            (two, 4, 4, true),
            (two, 1, 3, false),
            (two, 4, 4, false),
        ] {
            live(b, false, len, callers, workers, polite);
        }
    }
    if want("memory") {
        memory(b, host::SURE, true);
        (0..host::GIVE_BACKS.len()).for_each(|how| memory(b, how, false));
    }
    println!("ROW end {}", load());
}

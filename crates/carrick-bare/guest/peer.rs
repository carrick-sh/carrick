//! A guest that does what the script in its launch's payload says: the kernel's end of the wire, for tests
//! of the host's end. [`Step`](carrick_bare::peer::Step) has the words.
//!
//! It writes slots and rings as plain numbers, past `Slot::ask` and `Ring::push`, so it can send what they
//! never would. It reads replies the way every kernel does.
#![cfg_attr(target_os = "none", no_std, no_main)]

#[cfg(target_os = "none")]
mod guest {
    #[cfg(target_arch = "aarch64")]
    use carrick_cpu_arm64 as leaf;
    #[cfg(target_arch = "x86_64")]
    use carrick_cpu_x86 as leaf;

    use carrick_arch::*;
    use carrick_bare::peer::{COMMAND_LEN, COMMANDS, PERSONALITY, Step, commands, data};
    use carrick_wire::{
        BootRecord, Command, CpuRings, CrashRecord, Cursor, MAX_CPUS, Racy, Request, SLOTS, SlotId,
        SlotTable, Span, Verb,
    };
    use core::{
        fmt::{self, Write},
        panic::PanicInfo,
        ptr::NonNull,
        sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering::*},
    };
    type A = leaf::programs::Cpu;

    static RECORD: AtomicPtr<BootRecord> = AtomicPtr::new(core::ptr::null_mut());
    /// How many scripts there have been. Each CPU goes through all of them.
    static SCRIPTS: AtomicU32 = AtomicU32::new(0);
    /// The machine should stop, and there are no more scripts.
    static STOP: AtomicBool = AtomicBool::new(false);
    /// How many of a script's steps are done, by whichever CPU.
    static DONE: AtomicU32 = AtomicU32::new(0);
    /// How many CPUs have finished the script.
    static FINISHED: AtomicU32 = AtomicU32::new(0);
    /// How often the last [`Step::REPEAT`] has sent its slot.
    static REPEATS: AtomicU32 = AtomicU32::new(0);
    /// Slots that we have sent, and that no reply has come for.
    static OUT: [AtomicBool; SLOTS] = [const { AtomicBool::new(false) }; SLOTS];
    /// Each CPU that waits for replies, and has found too few of them.
    static ASLEEP: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

    #[derive(Clone, Copy)]
    struct Cx {
        cpu: CpuId,
        record: &'static BootRecord,
    }

    #[unsafe(no_mangle)]
    fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! {
        RECORD.store(core::ptr::from_ref(record).cast_mut(), Release);
        let cx = Cx { cpu, record };
        for script in 1.. {
            let steps = if cpu == CpuId(0) {
                let steps = cx.next_script();
                FINISHED.store(0, Relaxed);
                DONE.store(0, Relaxed);
                STOP.store(steps.is_none(), Relaxed);
                SCRIPTS.store(script, Release);
                cx.wake_others();
                steps
            } else {
                cx.sleep_until(|| SCRIPTS.load(Acquire) == script);
                (!STOP.load(Relaxed)).then(|| cx.payload())
            };
            let Some(steps) = steps else {
                A::halt(HaltCode::DONE)
            };
            cx.follow(&steps);
            FINISHED.fetch_add(1, AcqRel);
            A::wake(CpuId(0));
            if cpu == CpuId(0) {
                cx.sleep_until(|| FINISHED.load(Acquire) == record.cpus);
            }
        }
        unreachable!("nobody has that many scripts")
    }

    impl Cx {
        /// Asks for a command, and waits for it. `None` is the end. There are no programs here, so there is nothing
        /// to do for a kill.
        fn next_script(self) -> Option<Racy<'static>> {
            loop {
                let command = self.next_command();
                match Verb::numbered(command.verb) {
                    Some(Verb::Launch) => {
                        assert_eq!(command.personality, PERSONALITY);
                        return Some(self.payload());
                    }
                    Some(Verb::Stop) => {
                        assert_eq!(command.job.0, 0, "stop has no job");
                        return None;
                    }
                    Some(Verb::Kill) => assert_ne!(command.job.0, 0, "kill has a job"),
                    None => panic!("nobody knows verb {}", command.verb),
                }
            }
        }
        fn next_command(self) -> Command {
            let into = Span {
                at: commands(self.record),
                len: COMMAND_LEN,
            };
            let slot = &self.table().slots[COMMANDS as usize];
            slot.ask(&Request::NextCommand { into });
            self.push(COMMANDS);
            A::doorbell();
            self.wait_for(1);
            let reply = slot.answered().expect("a good reply");
            assert_eq!(reply.error, None, "no command");
            let command = self.command();
            let len = size_of::<Command>() as u64 + u64::from(command.payload);
            assert_eq!(reply.count, len, "a command of another length");
            command
        }
        fn command(self) -> Command {
            let all = self.ram(commands(self.record), COMMAND_LEN as usize);
            all.read(0).expect("a command")
        }
        fn payload(self) -> Racy<'static> {
            let all = self.ram(commands(self.record), COMMAND_LEN as usize);
            let len = self.command().payload as usize;
            all.part(size_of::<Command>(), len).expect("it fits")
        }

        /// Each CPU goes through all steps, and does those that are its own.
        fn follow(self, steps: &Racy<'_>) {
            let mut turn = CpuId(0);
            for i in 0.. {
                let step = steps.read::<Step>(i as usize * size_of::<Step>());
                let Some(step) = step.filter(|step| step.what != Step::END) else {
                    return;
                };
                if turn == self.cpu {
                    self.sleep_until(|| DONE.load(Acquire) == i);
                    self.act(&step);
                    DONE.store(i + 1, Release);
                    if step.what == Step::ON {
                        A::wake(CpuId(step.n));
                    }
                }
                turn = match step.what {
                    Step::ON => CpuId(step.n),
                    Step::FLOOD if turn == self.cpu => self.flood(step.n),
                    Step::FLOOD if self.cpu == CpuId(0) => loop {
                        A::doorbell()
                    },
                    Step::SLEEP if turn != self.cpu && self.cpu == CpuId(0) => {
                        self.sleep_until(|| DONE.load(Acquire) == i);
                        while !ASLEEP[turn.0 as usize].load(Acquire) {
                            core::hint::spin_loop()
                        }
                        self.push(step.n);
                        A::doorbell();
                        self.wait_for(1);
                        turn
                    }
                    _ => turn,
                };
            }
        }
        fn act(self, step: &Step) {
            let Step { what, n, bytes } = *step;
            match what {
                Step::ON => assert!(n < self.record.cpus, "there is no CPU {n}"),
                Step::WRITE => {
                    let at = self.record.slots + u64::from(n) * 128;
                    self.ram(Gpa(at), 128).copy_from(&bytes);
                }
                Step::PUSH => self.push(n),
                Step::CLAIM => {
                    self.outbox_tail().fetch_add(n, Release);
                }
                Step::PUT => {
                    let ram_end = self.record.ram_base + self.record.ram_len;
                    let at = data(ram_end).0 + u64::from(n);
                    self.ram(Gpa(at), bytes.len()).copy_from(&bytes);
                }
                Step::RING => A::doorbell(),
                Step::WAIT => self.wait_for(n),
                Step::EXPECT => {
                    let reply = self.table().slots[n as usize].answered().expect("a reply");
                    let mut all = Cursor::new(&bytes);
                    let (count, error) = (all.take::<u64>(), all.take::<u32>());
                    let (count, error) = (count.expect("a count"), error.expect("an error"));
                    let got = (reply.count, reply.error.map_or(0, |why| why as u32));
                    assert_eq!(got, (count, error), "the reply to slot {n}");
                }
                Step::ALL => {
                    let all = self.ram(Gpa(self.record.slots), SLOTS * 128);
                    for n in 0..SLOTS {
                        all.part(n * 128, 128).expect("a slot").copy_from(&bytes);
                        self.push(n as u32);
                    }
                }
                Step::SEED => {
                    let ram_end = self.record.ram_base + self.record.ram_len;
                    let at = Gpa(data(ram_end).0 + u64::from(n));
                    let seed = self.ram(Gpa(self.record.seed), 32);
                    seed.move_to(&self.ram(at, 32));
                }
                Step::REPEAT => {
                    let refused = (1..=1000).any(|times| {
                        REPEATS.store(times, Relaxed);
                        self.push(n);
                        A::doorbell();
                        self.wait_for(1);
                        let reply = self.table().slots[n as usize].answered();
                        reply.expect("a good reply").error.is_some()
                    });
                    assert!(refused, "a thousand times, and nobody has refused it");
                }
                Step::REPEATED => {
                    let slot = &self.table().slots[n as usize];
                    let Ok(Request::Close { stream, after }) = slot.asked() else {
                        panic!("slot {n} closes nothing")
                    };
                    let after = after + REPEATS.load(Relaxed);
                    slot.ask(&Request::Close { stream, after })
                }
                Step::FLOOD => assert_ne!(self.cpu, CpuId(0), "nobody would ring"),
                Step::SLEEP => {
                    assert_ne!(self.cpu, CpuId(0), "nobody would send");
                    A::wake(CpuId(0));
                    self.wait_for(1)
                }
                Step::LATE => {
                    while self.replies_there() < n {
                        core::hint::spin_loop()
                    }
                }
                Step::HALT => A::halt(HaltCode(n)),
                Step::PANIC => {
                    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                    let why = core::str::from_utf8(&bytes[..len]).expect("text");
                    panic!("{why}")
                }
                other => panic!("nobody knows step {other}"),
            }
        }

        /// As `Ring::push`, but for any number.
        fn push(self, n: u32) {
            if let Some(out) = OUT.get(n as usize) {
                out.store(true, Relaxed);
            }
            self.send(n);
        }
        fn send(self, n: u32) {
            let tail = self.outbox_tail();
            let sent = tail.load(Relaxed);
            let place = u64::from(sent) % SLOTS as u64;
            self.number(256 + place * 4).store(n, Relaxed);
            tail.store(sent.wrapping_add(1), Release);
        }
        /// The outbox of CPU 0 is full, or nearly.
        fn flood(self, n: u32) -> ! {
            let first = Cx {
                cpu: CpuId(0),
                ..self
            };
            let (tail, head) = (first.outbox_tail(), first.number(128));
            loop {
                if tail.load(Relaxed).wrapping_sub(head.load(Relaxed)) < SLOTS as u32 {
                    first.send(n);
                }
            }
        }
        /// `Ring::tail` of this CPU's outbox.
        fn outbox_tail(self) -> &'static AtomicU32 {
            self.number(0)
        }
        /// How many replies have come to this CPU that it hasn't taken. It takes none.
        fn replies_there(self) -> u32 {
            let ring = core::mem::offset_of!(CpuRings, replies) as u64;
            let (tail, head) = (self.number(ring), self.number(ring + 128));
            tail.load(Acquire).wrapping_sub(head.load(Relaxed))
        }
        /// So many bytes into this CPU's rings. Its outbox is the first.
        fn number(self, skip: u64) -> &'static AtomicU32 {
            let rings = (&raw const self.table().cpus[self.cpu.0 as usize]).addr();
            let table = core::ptr::from_ref(self.table()).addr();
            let at = self.record.slots + (rings - table) as u64 + skip;
            self.ram(Gpa(at), 4).view(0).expect("aligned")
        }
        /// Sleeps until so many more replies have come, each for a slot that we have sent.
        fn wait_for(self, mut n: u32) {
            let me = self.cpu.0 as usize;
            let replies = &self.table().cpus[me].replies;
            self.sleep_until(|| {
                while let Some(SlotId(slot)) = replies.pop().expect("a good ring") {
                    let was_out = OUT[slot as usize].swap(false, Relaxed);
                    assert!(was_out, "slot {slot} was answered, and it wasn't out");
                    n = n.checked_sub(1).expect("a reply too many");
                }
                ASLEEP[me].store(n > 0, Release);
                n == 0
            });
        }
        fn sleep_until(self, mut ready: impl FnMut() -> bool) {
            loop {
                // First this, then the look. So whatever comes after the look keeps us awake.
                A::cpu().pending.swap(0, SeqCst);
                if ready() {
                    return;
                }
                A::idle();
            }
        }
        fn wake_others(self) {
            for cpu in 1..self.record.cpus {
                A::wake(CpuId(cpu));
            }
        }

        fn table(self) -> &'static SlotTable {
            let all = self.ram(Gpa(self.record.slots), size_of::<SlotTable>());
            all.view(0).expect("aligned")
        }
        fn ram(self, at: Gpa, len: usize) -> Racy<'static> {
            // SAFETY: only the tests' own places, which stay, and nobody has a reference to them.
            unsafe { Racy::new(place(at), len) }
        }
    }
    fn place(at: Gpa) -> NonNull<u8> {
        let (frame, skip) = (at.0 / PAGE as u64, at.0 as usize % PAGE);
        // SAFETY: inside the frame. All of RAM lies in one window.
        unsafe { A::window(Frame(frame)).add(skip) }
    }

    #[panic_handler]
    fn panic(info: &PanicInfo<'_>) -> ! {
        // SAFETY: it is null, or the loader's own record.
        if let Some(record) = unsafe { RECORD.load(Acquire).as_ref() } {
            let mine = u64::from(A::cpu().id.0) * size_of::<CrashRecord>() as u64;
            // SAFETY: the loader made one for each CPU, and all its uses are atomic.
            let mine = unsafe {
                place(Gpa(record.crash + mine))
                    .cast::<CrashRecord>()
                    .as_ref()
            };
            let mut words = Words(mine, 0);
            let _ = write!(words, "{}", info.message()); // what doesn't fit is left out
            mine.text_len.store(words.1 as u32, Release);
        }
        A::halt(HaltCode::FATAL)
    }
    struct Words(&'static CrashRecord, usize);
    impl Write for Words {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            for byte in s.bytes() {
                let place = self.0.text.get(self.1).ok_or(fmt::Error)?;
                place.store(byte, Relaxed);
                self.1 += 1;
            }
            Ok(())
        }
    }

    #[used]
    #[unsafe(link_section = ".note.carrick")]
    static NOTE: carrick_wire::ElfNote = {
        let none = carrick_wire::PersonalityName::of(b"");
        leaf::note([PERSONALITY, none, none, none])
    };
}

/// The guest only runs in a machine of its own.
#[cfg(not(target_os = "none"))]
fn main() {}

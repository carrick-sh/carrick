//! One look at a CPU while it runs.
use super::*;
use std::sync::Condvar;

/// Where our kernels' own half begins. The test shows it the same tables as the lower one.
const UPPER: u64 = 0xffff_8000_0000_0000;

/// Keeps what each look says, in its order.
#[derive(Default)]
struct Heard(Mutex<Vec<CpuLook>>, Condvar);
impl Sees for Heard {
    fn saw(&self, look: CpuLook) {
        self.0.lock().unwrap().push(look);
        self.1.notify_all();
    }
}
impl Heard {
    /// What the looks saw, once there are so many.
    fn all(&self, n: usize) -> Vec<Result<Seen, Missed>> {
        let all = self.0.lock().unwrap();
        let few = |all: &mut Vec<CpuLook>| all.len() < n;
        let (all, waited) = self.1.wait_timeout_while(all, STUCK, few).unwrap();
        assert!(!waited.timed_out(), "only {all:x?} was heard");
        all.iter().map(|look| look.saw.clone()).collect()
    }
}
/// Asks CPU 0, and waits for the answer.
fn ask(vm: &Kvm) -> Result<Seen, Missed> {
    let heard = Arc::new(Heard::default());
    let to: Arc<dyn Sees> = heard.clone();
    vm.ask([CpuId(0)], &to);
    heard.all(1).remove(0)
}

/// One machine works in the kernel's half, one in a program's, and one sleeps. Only the test ends any of it.
#[test]
fn a_look_says_where_a_cpu_is() {
    let m = Machine::new(1);
    m.set(ROOT + 256 * 8, m.get(ROOT));
    m.while_running(UPPER + at!(stand), |run| {
        run.wait("it never came up", || m.get(DATA) == 1);
        for _ in 0..100 {
            let saw = ask(&m.kvm);
            let Ok(Seen::InTheKernel(registers)) = saw else {
                panic!("the CPU that works: {saw:x?}")
            };
            // It may still be on its way there, by one instruction.
            let place = [at!(stands), at!(spin)].map(|at| UPPER + at);
            assert!(
                (place[0]..place[1]).contains(&registers.pc.0),
                "{registers:x?}"
            );
            // The numbers of the unwind tables, and not of the instructions.
            for (which, value) in [
                (3, 0x103),
                (4, 0),
                (5, DATA),
                (6, 0x106),
                (7, 0x107),
                (15, 0x10f),
            ] {
                let said = registers.get(TableRegister(which));
                assert_eq!(said, Some(value), "register {which}");
            }
        }
        assert_eq!(run.stops[0].load(SeqCst), 0, "a look isn't a kick");
    });
    assert_eq!(ask(&m.kvm), Err(Missed::NotRunning), "the CPU is gone");

    let m = Machine::new(1);
    m.while_running(at!(spin), |run| {
        run.wait("it never came up", || m.get(DATA) > 0);
        assert_eq!(ask(&m.kvm), Ok(Seen::InAProgram));
    });
    let m = Machine::new(1);
    m.while_running(at!(idle), |run| {
        run.wait("it never slept", || ask(&m.kvm) == Ok(Seen::Idle));
        for _ in 0..100 {
            assert_eq!(ask(&m.kvm), Ok(Seen::Idle), "a look wakes nobody");
        }
        // And it still hears an interrupt.
        m.kvm.interrupt(CpuId(0));
        run.wait("a look took an interrupt", || m.get(DATA) == 1);
        assert_eq!(run.stops[0].load(SeqCst), 0, "a look isn't a kick");
    });
}

/// The CPU is out of the guest because it rings. Somebody kicks it then, and somebody else asks where it is, twice. All of that is one signal, and
/// the CPU stops for the kick. The second question still gets an answer. The first one had none in time.
#[test]
fn a_look_and_a_kick_may_come_together() {
    let m = Machine::new(1);
    let heard = Arc::new(Heard::default());
    let (vm, to) = (Arc::downgrade(&m.kvm), heard.clone());
    let to: Arc<dyn Sees> = to;
    let meanwhile = move || {
        let vm = vm.upgrade().expect("it runs");
        vm.kick(CpuId(0));
        vm.ask([CpuId(0)], &to);
        vm.ask([CpuId(0)], &to);
    };
    assert!(m.rings.2.set(Box::new(meanwhile)).is_ok());
    let (mut cpu, all) = m.bind(at!(ring));
    let stop = cpu.run(&all);
    assert!(matches!(stop, Stop::Kicked), "{stop:?}");
    m.kvm.lookout().close();
    let answers = [Err(Missed::Late), Ok(Seen::InAProgram)];
    assert_eq!(heard.all(2), answers, "the look has an answer");
}

//! Linux programs on the fake CPU, where a test says who comes first, and when the memory runs out.
use carrick_arch::Arch;
use carrick_elf::SegmentFlags;
use carrick_guest_linux::Linux;
use carrick_kernel::{
    AllIdle, Cx, Exiting, Finding, Launch, Personality, Real, Roles, ThreadRole, Trouble, run,
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, Step},
    hoard::{Free, Hoard},
    hosted::{
        EXITED, PAGE, Part, Slow, THERE, boot_with, code, launch, launch_as, linux_program, stop,
        with_a_third,
    },
    toy::{TOY, Toy, ToyRegs, load_code},
};
use carrick_linux_abi::{Features, LINUX};
use carrick_mem::{Pool, Pooled, Ref, Sys, as_dyn};
use carrick_sync::{Alerts, At, Drain, Top};
use carrick_wire::{End, How, PersonalityName, StartError};
use std::sync::Mutex;

/// A program whose calls take all the memory that is free, and give it back. It's launched as the toy.
struct Thief<S: Sys> {
    toy: Toy<S>,
    threads: Pool<Thread<S>>,
}
struct Thread<S: Sys>(Mutex<Option<Hoard<S>>>);
const TAKE: u64 = 1;
const GIVE: u64 = 2;
const RAM: u64 = 64 << 20;

impl<S: Sys> Pooled for Thread<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Personality<S> for Thief<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn name(&self) -> PersonalityName {
        TOY
    }
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let process = self.toy.admit(at, what)?.process;
        let thread = Ref::new(at, &self.threads, Thread(Mutex::new(None)))?;
        let thread = as_dyn!(thread, dyn ThreadRole<S>);
        Ok(Roles { process, thread })
    }
    fn load(&self, cx: &mut Cx<'_, S>, what: &Launch<S>) -> Result<(), StartError> {
        load_code(cx, &what.payload)
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
}
impl<S: Sys> ThreadRole<S> for Thread<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let mut hoard = self.0.lock().expect("a panic ends the process");
        match cx.regs().call() {
            [TAKE, ..] => {
                let mut all = Hoard::new(&mut cx.at, RAM);
                all.leave(&mut cx.at, Free::Apart(0), None, None);
                *hoard = Some(all)
            }
            [GIVE, ..] => {
                let all = hoard.take().expect("it has taken it");
                all.give_back(&mut cx.at);
                let (how, code) = (How::Exited, 0);
                cx.end_process(End { how, code })
            }
            call => unreachable!("{call:?}"),
        }
    }
    fn trouble(&self, _: &mut Cx<'_, S>, trouble: Trouble) {
        unreachable!("{trouble:?}")
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        unreachable!("nobody posts any")
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}

/// Where a Linux program has its code, a page of its own, and another one so far away that no page table has both.
const AT: u64 = 0x40_0000;
const OWN: u64 = AT + PAGE as u64;
const FAR: u64 = 0x1_0000_0000;
/// Where the test holds a child, first at one and then at the other. The file has nothing for that page, so the loader
/// never comes there.
const FIRST: u64 = OWN + PAGE as u64 / 2;
const SECOND: u64 = FIRST + 8;

/// It begins at this step.
fn program(steps: &[Step], begins: u64) -> Vec<u8> {
    let code = code(steps);
    let part = |at, may, bytes| {
        let len = PAGE;
        Part {
            at,
            may,
            bytes,
            len,
        }
    };
    let parts = [
        part(AT, SegmentFlags::EXECUTE, &code[..]),
        part(OWN, SegmentFlags::WRITE, &[]),
        part(FAR, SegmentFlags::WRITE, &[7; PAGE]),
    ];
    linux_program(Features::default(), &parts, AT + begins * Step::LEN)
}
const WRITE: u64 = 1;
const CLONE: u64 = 56;
const WAIT4: u64 = 61;
const EXIT_GROUP: u64 = 231;
const SIGCHLD: u64 = 17;
const SIGKILL: u64 = 9;

/// A child writes from a page that it has with its parent, and there is no memory for its page tables. That is nobody's
/// mistake, so it can't be EFAULT: the child is killed, and its parent hears of it.
///
/// Only a child has page tables that are still empty. In any other program whatever a call reads is there already.
#[test]
fn no_memory_for_a_childs_write() {
    alone("no_memory_for_a_childs_write", || {
        let mut host = boot_with(2, RAM, |record, cpu| {
            run::<FakeCpu>(record, cpu, |kinds, at| {
                type S = Real<FakeCpu>;
                let (toy, threads) = (Toy::new(|| ()), Pool::new::<S>());
                kinds.add(at, Thief { toy, threads })?;
                kinds.add(at, Linux::default())
            })
        });
        let steps = [
            // The child. If it lives on, it ends with 3.
            Step::Load(FIRST),
            Step::Load(SECOND),
            Step::Call([WRITE, with_a_third(1, 8), FAR]),
            Step::Call([EXIT_GROUP, 3, 0]),
            // The parent. Its first child has number 2. It ends with 3 too, unless that has been killed.
            Step::Call([CLONE, SIGCHLD, 0]),
            Step::Until { back: 5, n: 2 },
            Step::Store(OWN, 0),
            Step::Call([WAIT4, u32::MAX.into(), OWN]),
            Step::Load(OWN),
            Step::Until {
                back: 6,
                n: SIGKILL,
            },
            Step::Call([EXIT_GROUP, 0, 0]),
        ];
        let mut slow = Slow::new(PAGE);
        [FIRST, SECOND, THERE]
            .into_iter()
            .for_each(|at| host.hold(at));
        launch_as(&mut host, LINUX, 1, [0, 1, 0], &program(&steps, 4));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held().len(), 1, "the child has begun");

        let thief = [
            Step::Call([TAKE, 0, 0]),
            Step::Load(THERE),
            Step::Call([GIVE, 0, 0]),
        ];
        launch(&mut host, 2, [0; 3], &code(&thief));
        // Only one CPU hears of that. If it's the child's, it does so now, and before the child's next step.
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        places.sort();
        let want = [THERE, SECOND];
        assert_eq!(places, want, "all the memory is gone, and the child writes");
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert!(
            slow.news.contains(&(1, EXITED)),
            "a child without memory is killed: {:?}",
            slow.news
        );
        host.let_go(THERE);
        slow.serve(&mut host, |_, _| ());
        assert!(slow.news.contains(&(2, EXITED)));
        stop(host)
    })
}

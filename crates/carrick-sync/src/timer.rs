//! A time that something waits for which has no thread.
use crate::{At, Clock, Gate, Level, Node, Observer, Platform, Spin, Ticks, TimerL, Waits, wrong};
use core::fmt;

/// When this time comes, its owner hears of it: [`Observer`] for [`Clock`]. It stands at the clock of the CPU that has set it last, because no CPU
/// can set another's alarm.
///
/// **Its owner has a lock around each call here,** the same one each time, and what the timer is set to is under that lock too. So nobody else
/// moves it meanwhile.
///
/// **A call may come late.** The clock grants, and `granted` runs only at the CPU's next drain point. Somebody may have set the timer anew in
/// between, or stopped it. So `granted` takes the owner's lock, looks at what the timer is set to by now, and whether that has come. It may have,
/// although another clock has the timer by then. That's why each [`set`](Timer::set) begins with taking it off, whoever calls it.
pub struct Timer<P: Platform>(Node<Clock, TimerL, P>);
impl<P: Platform> Timer<P> {
    /// It is set to nothing.
    #[expect(
        clippy::new_without_default,
        reason = "as a node: whoever makes one says so"
    )]
    pub fn new() -> Self {
        Timer(Node::new())
    }
    /// It waits for `when` from now on, and for nothing else. If that has come already, `granted` runs at this CPU's next drain point.
    pub fn set<O: Observer<Clock>, H: Spin>(
        at: &mut At<'_, H>,
        owner: &O::Ref,
        timer: fn(&O) -> &Timer<P>,
        when: Ticks,
    ) {
        let this = timer(owner);
        if !wrong!(ATimerIsSetWhereItStands) {
            this.stop(at)
        }
        (this.0).enrol::<O, H>(at, owner.clone(), P::clock(), when)
    }
    /// It waits for nothing afterwards. If its time came a moment ago and its owner hasn't heard of that, it won't, but for a call that has begun
    /// already.
    pub fn stop<H: Spin>(&self, at: &mut At<'_, H>) {
        let Some(its) = self.clock() else { return };
        #[cfg(carrick_planted)]
        let its = if wrong!(ATimerLeavesThisCpusClock) {
            P::clock()
        } else {
            its
        };
        let _it_was_too_late = its.withdraw(at, &self.0);
    }
    /// For the idle check: as [`Gate::check`], and it knows by itself which clock it stands at.
    pub fn check<H: Level>(&self, at: &mut At<'_, H>, out: &mut dyn fmt::Write) -> Waits {
        match self.clock() {
            Some(its) => its.check(at, &self.0, out),
            None => Waits::No,
        }
    }
    /// The one that it was set at last.
    fn clock(&self) -> Option<&Gate<Clock, TimerL, P>> {
        // SAFETY: only `set` has sent it there, so it's a CPU's clock, and none of those ever goes away. And nobody moves it to another one, because
        // its owner's lock is around each call here, or every CPU is idle.
        unsafe { self.0.home().as_ref() }
    }
}

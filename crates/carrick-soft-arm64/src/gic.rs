//! One PE's GICv3 CPU interface, with every interrupt that has come to it. Arm IHI 0069H: 1.2 (interrupt types), 4.1
//! (interrupt life cycle: inactive, pending, active, active and pending),
//! 4.8 (priority, running priority and the priority mask), 12.2
//! (`ICC_IAR1_EL1`, `ICC_EOIR1_EL1`, `ICC_SGI1R_EL1`). Group 1 only, with
//! `ICC_CTLR_EL1.EOImode` 0 (an EOI drops priority and deactivates) and
//! binary point 0 (preemption compares whole priorities). No EL2 or EL3.
//!
//! What the guest writes to the distributor and the redistributors comes
//! here from `interrupts`; the guest owns the priority mask, the group
//! enable, acknowledge, end of interrupt and SGI generation. A level-sensitive line
//! (the virtual timer's PPI) is pending while its input is asserted and is
//! not latched; an SGI is edge-triggered and latched until acknowledged.

/// What `ICC_IAR1_EL1` returns when no interrupt can be acknowledged.
pub const SPURIOUS_INTID: u32 = 1023;

/// The PPI the EL1 virtual timer drives (Arm BSA/SBSA: INTID 27).
pub const VIRTUAL_TIMER_INTID: u32 = 27;

/// SGIs and PPIs: so many interrupts are private to one PE, and come first.
pub const PRIVATE: usize = 32;
/// The private ones, and those that the distributor sends to one PE or another.
pub const INTERRUPTS: usize = 128;

/// The idle running priority: no interrupt is active.
const IDLE_PRIORITY: u8 = 0xff;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GicCpuInterface {
    /// One bit for each interrupt: it is enabled, and its group is on.
    enabled: u128,
    /// The latch of edge-triggered interrupts that have come to this PE.
    pending: u128,
    /// Acknowledged, and not yet ended.
    active: u128,
    /// Lower values are higher priority.
    priority: [u8; INTERRUPTS],
    /// `ICC_PMR_EL1`: an interrupt is signalled only at a higher priority.
    priority_mask: u8,
    /// `ICC_IGRPEN1_EL1.Enable`.
    group1: bool,
}

impl Default for GicCpuInterface {
    /// The reset state a CPU interface leaves to its bring-up: nothing
    /// enabled, every priority masked, group 1 disabled.
    fn default() -> Self {
        Self {
            enabled: 0,
            pending: 0,
            active: 0,
            priority: [0; INTERRUPTS],
            priority_mask: 0,
            group1: false,
        }
    }
}

const fn bit_of(intid: u32) -> Option<u128> {
    if (intid as usize) < INTERRUPTS {
        Some(1 << intid)
    } else {
        None
    }
}

impl GicCpuInterface {
    /// Redistributor bring-up of one private interrupt: its priority and
    /// enable (`GICR_IPRIORITYR<n>`, `GICR_ISENABLER0`).
    pub fn enable(&mut self, intid: u32, priority: u8) {
        if let Some(bit) = bit_of(intid) {
            self.priority[intid as usize] = priority;
            self.enabled |= bit;
        }
    }

    /// What the distributor and this PE's redistributor say of every interrupt.
    pub fn set_up(&mut self, enabled: u128, priority: [u8; INTERRUPTS]) {
        self.enabled = enabled;
        self.priority = priority;
    }

    pub fn priority_mask(&self) -> u8 {
        self.priority_mask
    }

    pub fn group1(&self) -> bool {
        self.group1
    }

    /// CPU-interface bring-up: `ICC_PMR_EL1` and `ICC_IGRPEN1_EL1`.
    pub fn configure(&mut self, priority_mask: u8, group1: bool) {
        self.priority_mask = priority_mask;
        self.group1 = group1;
    }

    /// An edge-triggered interrupt has come to this PE (`true`), or is taken
    /// back (`false`).
    pub fn set_pending(&mut self, intid: u32, pending: bool) {
        if let Some(bit) = bit_of(intid) {
            if pending {
                self.pending |= bit;
            } else {
                self.pending &= !bit;
            }
        }
    }

    /// Whether `intid`'s pending latch is set.
    #[must_use]
    pub const fn is_latched(&self, intid: u32) -> bool {
        match bit_of(intid) {
            Some(bit) => self.pending & bit != 0,
            None => false,
        }
    }

    /// Whether `intid` is active (acknowledged and not yet ended).
    #[must_use]
    pub const fn is_active(&self, intid: u32) -> bool {
        match bit_of(intid) {
            Some(bit) => self.active & bit != 0,
            None => false,
        }
    }

    /// 4.8.4: the priority of the highest-priority active interrupt.
    fn running_priority(&self) -> u8 {
        let mut running = IDLE_PRIORITY;
        let mut active = self.active;
        while active != 0 {
            let intid = active.trailing_zeros();
            running = running.min(self.priority[intid as usize]);
            active &= active - 1;
        }
        running
    }

    /// The interrupt the CPU interface signals given the asserted level
    /// inputs `lines`: the highest-priority (then lowest INTID) enabled,
    /// pending and inactive interrupt whose priority passes both the
    /// priority mask and the running priority.
    fn highest_pending(&self, lines: u32) -> Option<u32> {
        if !self.group1 {
            return None;
        }
        let threshold = self.priority_mask.min(self.running_priority());
        let mut candidates = (self.pending | u128::from(lines)) & self.enabled & !self.active;
        let mut best: Option<(u8, u32)> = None;
        while candidates != 0 {
            let intid = candidates.trailing_zeros();
            let priority = self.priority[intid as usize];
            if priority < threshold && best.is_none_or(|(p, _)| priority < p) {
                best = Some((priority, intid));
            }
            candidates &= candidates - 1;
        }
        best.map(|(_, intid)| intid)
    }

    /// Whether the CPU interface asserts the PE's IRQ input. This is the
    /// WFI wake-up condition whatever `PSTATE.I` says (D1.16.2).
    #[must_use]
    pub fn signals_irq(&self, lines: u32) -> bool {
        self.highest_pending(lines).is_some()
    }

    /// 12.2.11 `ICC_IAR1_EL1` read: acknowledge the signalled interrupt
    /// (pending becomes active; a level input stays pending while asserted),
    /// or [`SPURIOUS_INTID`].
    pub fn acknowledge(&mut self, lines: u32) -> u32 {
        let Some(intid) = self.highest_pending(lines) else {
            return SPURIOUS_INTID;
        };
        let bit = 1 << intid;
        self.active |= bit;
        self.pending &= !bit;
        intid
    }

    /// 12.2.9 `ICC_EOIR1_EL1` write with EOImode 0: priority drop and
    /// deactivation of `intid`. A special or unacknowledged INTID is ignored.
    pub fn end_of_interrupt(&mut self, intid: u32) {
        if let Some(bit) = bit_of(intid) {
            self.active &= !bit;
        }
    }

    /// 12.2.21 `ICC_SGI1R_EL1` write by the PE with affinity `mpidr`: the
    /// SGI it makes pending on itself, if the target set includes it.
    /// `IRM` = 1 targets every PE except the writer.
    #[must_use]
    pub const fn sgi_for_self(sgi1r: u64, mpidr: u64) -> Option<u32> {
        Self::sgi_for(sgi1r, mpidr, mpidr)
    }

    /// 12.2.21 `ICC_SGI1R_EL1` write by the PE with affinity `writer`: the
    /// SGI it makes pending on the PE with affinity `target`, if the target
    /// set includes it. `IRM` = 1 targets every PE except the writer;
    /// otherwise the write names Aff3, Aff2 and Aff1, the range selector
    /// (Aff0 / 16) and a target list of Aff0 % 16.
    #[must_use]
    pub const fn sgi_for(sgi1r: u64, writer: u64, target: u64) -> Option<u32> {
        let intid = ((sgi1r >> 24) & 0xf) as u32;
        if sgi1r & IRM != 0 {
            return if affinity(writer) == affinity(target) {
                None
            } else {
                Some(intid)
            };
        }
        let aff0 = target & 0xff;
        if same_cluster(sgi1r, target) && sgi1r & (1 << (aff0 & 0xf)) != 0 {
            Some(intid)
        } else {
            None
        }
    }

    /// Whether a write by the PE with affinity `mpidr` targets any PE other
    /// than the writer: the provider must route it to the other seats.
    #[must_use]
    pub const fn sgi_reaches_another(sgi1r: u64, mpidr: u64) -> bool {
        if sgi1r & IRM != 0 {
            return true;
        }
        let list = sgi1r & 0xffff;
        let own = if same_cluster(sgi1r, mpidr) {
            1 << ((mpidr & 0xff) & 0xf)
        } else {
            0
        };
        list & !own != 0
    }
}

/// `ICC_SGI1R_EL1.IRM`: route to every PE except the writer.
const IRM: u64 = 1 << 40;

/// `MPIDR_EL1`'s affinity fields: Aff3 and Aff2..Aff0.
const fn affinity(mpidr: u64) -> u64 {
    mpidr & 0xff_00ff_ffff
}

/// Whether an `ICC_SGI1R_EL1` write's Aff3, Aff2, Aff1 and range selector
/// name the cluster of the PE with affinity `mpidr`.
const fn same_cluster(sgi1r: u64, mpidr: u64) -> bool {
    let aff0 = mpidr & 0xff;
    (sgi1r >> 16) & 0xff == (mpidr >> 8) & 0xff
        && (sgi1r >> 32) & 0xff == (mpidr >> 16) & 0xff
        && (sgi1r >> 48) & 0xff == (mpidr >> 32) & 0xff
        && (sgi1r >> 44) & 0xf == aff0 >> 4
}

#[cfg(test)]
mod tests {
    use super::*;

    const KICK: u32 = 15;
    const RESCHED: u32 = 14;

    fn brought_up() -> GicCpuInterface {
        let mut gic = GicCpuInterface::default();
        gic.enable(VIRTUAL_TIMER_INTID, 0x80);
        gic.enable(RESCHED, 0x90);
        gic.enable(KICK, 0xa0);
        gic.configure(0xf0, true);
        gic
    }

    /// What to write to `ICC_SGI1R_EL1` to reach the CPU with this `MPIDR_EL1` (GIC specification, 12.11).
    fn sgi_target_of(mpidr: u64) -> u64 {
        let level = |n: u32| (mpidr >> n) & 0xff;
        let own = level(0);
        (1 << (own & 0xf)) | (own >> 4) << 44 | level(8) << 16 | level(16) << 32 | level(32) << 48
    }

    #[test]
    fn reset_interface_signals_nothing() {
        let mut gic = GicCpuInterface::default();
        gic.set_pending(KICK, true);
        assert!(!gic.signals_irq(1 << VIRTUAL_TIMER_INTID));
        assert_eq!(gic.acknowledge(1 << VIRTUAL_TIMER_INTID), SPURIOUS_INTID);
    }

    #[test]
    fn acknowledge_takes_the_highest_priority_then_eoi_reopens() {
        let mut gic = brought_up();
        gic.set_pending(KICK, true);
        gic.set_pending(RESCHED, true);
        let timer = 1 << VIRTUAL_TIMER_INTID;
        assert_eq!(gic.acknowledge(timer), VIRTUAL_TIMER_INTID);
        // Running at the timer's priority, lower-priority SGIs wait.
        assert_eq!(gic.acknowledge(timer), SPURIOUS_INTID);
        // The level input stays asserted: after EOI it is pending again.
        gic.end_of_interrupt(VIRTUAL_TIMER_INTID);
        assert_eq!(gic.acknowledge(timer), VIRTUAL_TIMER_INTID);
        gic.end_of_interrupt(VIRTUAL_TIMER_INTID);
        // The guest drops the line (disables the timer).
        assert_eq!(gic.acknowledge(0), RESCHED);
        gic.end_of_interrupt(RESCHED);
        assert_eq!(gic.acknowledge(0), KICK);
        assert!(!gic.is_latched(KICK) && gic.is_active(KICK));
        gic.end_of_interrupt(KICK);
        assert_eq!(gic.acknowledge(0), SPURIOUS_INTID);
        assert!(!gic.signals_irq(0));
    }

    #[test]
    fn priority_mask_and_disabled_interrupts_are_not_signalled() {
        let mut gic = brought_up();
        gic.configure(0x90, true);
        gic.set_pending(KICK, true);
        gic.set_pending(RESCHED, true);
        assert!(!gic.signals_irq(0), "0x90 and 0xa0 do not pass PMR 0x90");
        assert!(gic.signals_irq(1 << VIRTUAL_TIMER_INTID));
        gic.set_pending(3, true);
        gic.configure(0xf0, true);
        assert_eq!(gic.acknowledge(0), RESCHED, "INTID 3 is not enabled");
    }

    #[test]
    fn sgi1r_targets_follow_affinity_and_irm() {
        let mpidr = 0x8000_0000 | (2 << 8) | 0x13;
        let own = sgi_target_of(mpidr);
        assert_eq!(
            GicCpuInterface::sgi_for_self(own | (u64::from(RESCHED) << 24), mpidr),
            Some(RESCHED)
        );
        // Same list bit, other range selector or cluster: another PE.
        assert_eq!(
            GicCpuInterface::sgi_for_self(own & !(0xf << 44), mpidr),
            None
        );
        assert_eq!(GicCpuInterface::sgi_for_self(own ^ (1 << 16), mpidr), None);
        // IRM: every PE but the writer.
        assert_eq!(GicCpuInterface::sgi_for_self(own | (1 << 40), mpidr), None);
    }

    #[test]
    fn sgi1r_reaches_the_targets_it_names_and_only_those() {
        let writer = 0x8000_0000;
        let sibling = 0x8000_0001;
        let far = 0x8000_0100;
        let to_sibling = sgi_target_of(sibling) | (u64::from(RESCHED) << 24);
        assert_eq!(
            GicCpuInterface::sgi_for(to_sibling, writer, sibling),
            Some(RESCHED)
        );
        assert_eq!(GicCpuInterface::sgi_for(to_sibling, writer, writer), None);
        assert_eq!(GicCpuInterface::sgi_for(to_sibling, writer, far), None);
        assert!(GicCpuInterface::sgi_reaches_another(to_sibling, writer));
        // Only the writer's own bit: nothing leaves it.
        let to_self = sgi_target_of(writer);
        assert!(!GicCpuInterface::sgi_reaches_another(to_self, writer));
        // The writer's own list bit in another cluster is another PE.
        assert!(GicCpuInterface::sgi_reaches_another(
            to_self ^ (1 << 16),
            writer
        ));
        // IRM: every PE but the writer, whatever the list says.
        let all = (1 << 40) | (u64::from(KICK) << 24);
        assert_eq!(GicCpuInterface::sgi_for(all, writer, far), Some(KICK));
        assert_eq!(GicCpuInterface::sgi_for(all, writer, writer), None);
        assert!(GicCpuInterface::sgi_reaches_another(all, writer));
    }
}

//! Failure-only rendering through the existing bounded EL1 diagnostic crossing.

#[cfg(test)]
std::thread_local! {
    static CAPTURE: std::cell::RefCell<Option<Vec<String>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn capture() {
    CAPTURE.with(|capture| assert!(capture.borrow_mut().replace(Vec::new()).is_none()));
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) fn take() -> Vec<String> {
    CAPTURE.with(|capture| capture.borrow_mut().take().unwrap())
}

#[inline(never)]
pub(crate) fn emit(arguments: core::fmt::Arguments<'_>) {
    #[cfg(test)]
    CAPTURE.with(|capture| {
        if let Some(lines) = capture.borrow_mut().as_mut() {
            lines.push(arguments.to_string());
        }
    });
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        let mut diagnostic = carrick_el1_abi::NativeDiagnostic::new();
        let _ = core::fmt::write(&mut diagnostic, arguments);
        carrick_el1::isa::aarch64::cross_hvc_native_diagnostic(&diagnostic);
    }
    #[cfg(not(any(test, all(target_os = "none", target_arch = "aarch64"))))]
    let _ = arguments;
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline(never)]
pub(crate) fn signal_terminal(
    frame: &carrick_el1_abi::TrapFrame,
    control: &carrick_el1_abi::ThreadControlSlot,
    entry: (u64, u64),
) {
    if let Some((signal, code, address, true)) = control.synchronous_fault() {
        emit(format_args!(
            "signal-terminal entry-esr={:#x} pc={:#x} far={address:#x} entry-far={:#x} signal={} code={code} blocked={:#x}",
            entry.0,
            frame.elr,
            entry.1,
            signal.number(),
            control.blocked().0,
        ));
    }
}

/// The shared fault policy left an owner's fault with no supply selected:
/// the record names the deciding branch before a signal answers it (#2668).
/// Failure-only: a selected supply or an owner wait never reaches here.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline(never)]
pub(crate) fn fault_verdict(
    frame: &carrick_el1_abi::TrapFrame,
    mm: u64,
    native: bool,
    verdict: carrick_el1::fault::FaultVerdict,
) {
    emit(format_args!(
        "fault-verdict esr={:#x} pc={:#x} far={:#x} mm={mm} native={native} code={:#x} verdict={verdict:?}",
        frame.esr,
        frame.elr,
        frame.far,
        verdict.code(),
    ));
}

/// The host refused an owner fault service: the ring answers with SIGSEGV.
#[inline(never)]
pub(crate) fn fault_refused(
    fault: carrick_guest_arch::FaultInfo,
    task: carrick_sched_core::process::TaskKey,
) {
    emit(format_args!(
        "fault-refused far={:#x} cause={:?} access={:?} {task}",
        fault.address.raw(),
        fault.cause,
        fault.access,
    ));
}

#[cfg(test)]
mod tests {
    /// #2668: the record names the deciding branch and its stable code.
    #[test]
    fn fault_verdict_record_names_the_deciding_branch() {
        super::capture();
        let frame = carrick_el1_abi::TrapFrame {
            esr: 0x9200_004f,
            elr: 0x40_1076,
            far: 0x4000_0001,
            ..carrick_el1_abi::TrapFrame::default()
        };
        super::fault_verdict(
            &frame,
            3,
            true,
            carrick_el1::fault::FaultVerdict::CowRefused(Some(
                carrick_el1_abi::CowDecline::Executable,
            )),
        );
        assert_eq!(
            super::take(),
            [
                "fault-verdict esr=0x9200004f pc=0x401076 far=0x40000001 mm=3 native=true \
                 code=0x90a verdict=CowRefused(Some(Executable))"
            ]
        );
    }

    /// #2818 seeded red-path known answer, step 1 of 3 (owner-approved on
    /// #231): this test fails on purpose, so the EL1-native main gate reports
    /// it as a fresh NEW key. It sits beside a test that gate's receipt lists
    /// as run (`fault_verdict_record_names_the_deciding_branch`), in the lib
    /// target the lane runs. Step 2 is an unrelated push that must stay red
    /// with the key carried; step 3 makes the test pass and the key resolves.
    #[test]
    fn carried_gate_known_answer_seeded_red() {
        let step = 1;
        assert_eq!(step, 3, "#2818 seeded red: fails until step 3 lands");
    }
}

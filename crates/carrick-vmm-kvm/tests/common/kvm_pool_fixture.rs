use carrick_mem::x86_initial_image::prepare_x86_elf;
use carrick_vmm_kvm::cpl0_boot::{Cpl0Carrier, InitialReservationLimits, InitialTaskBinding};

#[path = "physical_inventory.rs"]
mod physical_inventory;
pub(crate) use physical_inventory::physical_inventory;

#[path = "refusal_count.rs"]
#[allow(dead_code)]
pub mod refusal_count;

#[path = "bounded_child.rs"]
#[allow(dead_code)]
pub mod bounded_child;

pub fn run_pool_fixture(
    elf: &[u8],
    max_exits: usize,
) -> carrick_runtime::prepare::PreparedKvmPoolOutcome {
    run_pool_fixture_with(elf, max_exits, |_| {})
}

// This shared module is compiled as part of every KVM integration-test crate;
// only cpl0_entry links the separate injection-enabled CPL0 test artifact.
#[allow(dead_code)]
pub fn run_instrumented_pool_fixture(
    elf: &[u8],
    max_exits: usize,
) -> carrick_runtime::prepare::PreparedKvmPoolOutcome {
    try_run_instrumented_pool_fixture(elf, max_exits).expect("instrumented shared pool fixture")
}

#[allow(dead_code)]
pub fn try_run_instrumented_pool_fixture(
    elf: &[u8],
    max_exits: usize,
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_runtime::prepare::PreparedKvmPoolFailure,
> {
    let program = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None).expect("ELF program");
    try_run_program_with_dispatcher_image(
        &program,
        max_exits,
        ROOT_AFFINITY_ANY,
        |_| {},
        carrick_kernel::dispatch::SyscallDispatcher::default(),
        Some(include_bytes!(env!("CARRICK_X86_CPL0_TEST_IMAGE"))),
    )
}

/// [`try_run_instrumented_pool_fixture`] with `configure` applied to the
/// booted carrier before the pool runs.
#[allow(dead_code)]
pub fn try_run_instrumented_pool_fixture_with(
    elf: &[u8],
    max_exits: usize,
    configure: impl FnOnce(&mut Cpl0Carrier),
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_runtime::prepare::PreparedKvmPoolFailure,
> {
    let program = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None).expect("ELF program");
    try_run_program_with_dispatcher_image(
        &program,
        max_exits,
        ROOT_AFFINITY_ANY,
        configure,
        carrick_kernel::dispatch::SyscallDispatcher::default(),
        Some(include_bytes!(env!("CARRICK_X86_CPL0_TEST_IMAGE"))),
    )
}

#[allow(dead_code)]
pub fn run_instrumented_pool_fixture_with_dispatcher(
    elf: &[u8],
    max_exits: usize,
    dispatcher: carrick_kernel::dispatch::SyscallDispatcher,
) -> carrick_runtime::prepare::PreparedKvmPoolOutcome {
    let program = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None).expect("ELF program");
    try_run_program_with_dispatcher_image(
        &program,
        max_exits,
        ROOT_AFFINITY_ANY,
        |_| {},
        dispatcher,
        Some(include_bytes!(env!("CARRICK_X86_CPL0_TEST_IMAGE"))),
    )
    .expect("instrumented shared pool fixture")
}

pub fn run_pool_fixture_with(
    elf: &[u8],
    max_exits: usize,
    configure: impl FnOnce(&mut Cpl0Carrier),
) -> carrick_runtime::prepare::PreparedKvmPoolOutcome {
    try_run_pool_fixture_with(elf, max_exits, configure).expect("shared pool fixture")
}

pub fn try_run_pool_fixture_with(
    elf: &[u8],
    max_exits: usize,
    configure: impl FnOnce(&mut Cpl0Carrier),
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_kernel::run_result::RuntimeError,
> {
    let program = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None).expect("ELF program");
    try_run_program_with(&program, max_exits, configure)
}

pub fn try_run_program_with(
    program: &carrick_mem::elf::ElfProgram<'_>,
    max_exits: usize,
    configure: impl FnOnce(&mut Cpl0Carrier),
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_kernel::run_result::RuntimeError,
> {
    try_run_program_with_root_affinity(program, max_exits, ROOT_AFFINITY_ANY, configure)
}

/// The root may run on either guest CPU.
pub const ROOT_AFFINITY_ANY: u64 = 3;

pub fn try_run_program_with_root_affinity(
    program: &carrick_mem::elf::ElfProgram<'_>,
    max_exits: usize,
    affinity: u64,
    configure: impl FnOnce(&mut Cpl0Carrier),
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_kernel::run_result::RuntimeError,
> {
    try_run_program_with_root_affinity_typed(program, max_exits, affinity, configure)
        .map_err(|failure| failure.error)
}

pub fn try_run_program_with_root_affinity_typed(
    program: &carrick_mem::elf::ElfProgram<'_>,
    max_exits: usize,
    affinity: u64,
    configure: impl FnOnce(&mut Cpl0Carrier),
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_runtime::prepare::PreparedKvmPoolFailure,
> {
    try_run_program_with_dispatcher(
        program,
        max_exits,
        affinity,
        configure,
        carrick_kernel::dispatch::SyscallDispatcher::default(),
    )
}

pub fn try_run_program_with_dispatcher(
    program: &carrick_mem::elf::ElfProgram<'_>,
    max_exits: usize,
    affinity: u64,
    configure: impl FnOnce(&mut Cpl0Carrier),
    dispatcher: carrick_kernel::dispatch::SyscallDispatcher,
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_runtime::prepare::PreparedKvmPoolFailure,
> {
    try_run_program_with_dispatcher_image(program, max_exits, affinity, configure, dispatcher, None)
}

/// [`try_run_program_with_dispatcher`] on the test-support CPL0 image,
/// whose injection pseudo-syscalls a fixture may call.
#[allow(dead_code)]
pub fn try_run_instrumented_program_with_dispatcher(
    program: &carrick_mem::elf::ElfProgram<'_>,
    max_exits: usize,
    affinity: u64,
    dispatcher: carrick_kernel::dispatch::SyscallDispatcher,
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_runtime::prepare::PreparedKvmPoolFailure,
> {
    try_run_program_with_dispatcher_image(
        program,
        max_exits,
        affinity,
        |_| {},
        dispatcher,
        Some(include_bytes!(env!("CARRICK_X86_CPL0_TEST_IMAGE"))),
    )
}

fn try_run_program_with_dispatcher_image(
    program: &carrick_mem::elf::ElfProgram<'_>,
    max_exits: usize,
    affinity: u64,
    configure: impl FnOnce(&mut Cpl0Carrier),
    dispatcher: carrick_kernel::dispatch::SyscallDispatcher,
    production_image: Option<&[u8]>,
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_runtime::prepare::PreparedKvmPoolFailure,
> {
    let (carrier, root) =
        boot_program_carrier(program, affinity, configure, &dispatcher, production_image);
    carrick_runtime::prepare::try_run_prepared_kvm_pool(carrier, root, dispatcher, max_exits)
}

/// Run `elf` on the production pool under `test_control`.
#[allow(dead_code)]
pub fn try_run_pool_fixture_with_test_control(
    elf: &[u8],
    max_exits: usize,
    test_control: carrick_runtime::prepare::KvmPoolTestControl,
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_runtime::prepare::PreparedKvmPoolFailure,
> {
    let program = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None).expect("ELF program");
    let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    let (carrier, root) =
        boot_program_carrier(&program, ROOT_AFFINITY_ANY, |_| {}, &dispatcher, None);
    carrick_runtime::prepare::try_run_prepared_kvm_pool_with_test_control(
        carrier,
        root,
        dispatcher,
        max_exits,
        test_control,
    )
}

/// Run `elf` on the production pool with caller-supplied frame inventory,
/// syscall dispatcher, and `test_control`, invoking `before_run` after the
/// initial carrier is booted and before the pool runs.
#[allow(dead_code)]
pub fn try_run_pool_fixture_with_inventory_dispatcher_and_test_control(
    elf: &[u8],
    max_exits: usize,
    inventory: std::sync::Arc<dyn carrick_hal::PhysicalFrameInventory>,
    dispatcher: carrick_kernel::dispatch::SyscallDispatcher,
    test_control: carrick_runtime::prepare::KvmPoolTestControl,
    before_run: impl FnOnce(),
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_runtime::prepare::PreparedKvmPoolFailure,
> {
    let program = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None).expect("ELF program");
    let (carrier, root) = boot_program_carrier_with_inventory(
        &program,
        ROOT_AFFINITY_ANY,
        |_| {},
        &dispatcher,
        None,
        inventory,
    );
    before_run();
    carrick_runtime::prepare::try_run_prepared_kvm_pool_with_test_control(
        carrier,
        root,
        dispatcher,
        max_exits,
        test_control,
    )
}

/// Load the issued root of a booted production carrier on a real KVM
/// executor and retarget it to a committed `execve` successor (#2142).
#[allow(dead_code)]
pub fn witness_exec_retarget(elf: &[u8]) -> carrick_runtime::prepare::KvmExecRetargetWitness {
    let program = carrick_mem::elf::ElfProgram::load(elf, 62, &|_| None).expect("ELF program");
    let dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    let (carrier, root) =
        boot_program_carrier(&program, ROOT_AFFINITY_ANY, |_| {}, &dispatcher, None);
    carrick_runtime::prepare::witness_kvm_exec_retarget(carrier, root, dispatcher)
        .expect("KVM exec retarget witness")
}

/// Boot the production carrier for `program` with its issued root bound and
/// its initial MM loaded, stopped before any executor runs it.
#[allow(dead_code)]
pub fn boot_program_carrier(
    program: &carrick_mem::elf::ElfProgram<'_>,
    affinity: u64,
    configure: impl FnOnce(&mut Cpl0Carrier),
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    production_image: Option<&[u8]>,
) -> (Cpl0Carrier, carrick_kernel::kernel::KernelContext) {
    boot_program_carrier_with_inventory(
        program,
        affinity,
        configure,
        dispatcher,
        production_image,
        physical_inventory(),
    )
}

fn boot_program_carrier_with_inventory(
    program: &carrick_mem::elf::ElfProgram<'_>,
    affinity: u64,
    configure: impl FnOnce(&mut Cpl0Carrier),
    dispatcher: &carrick_kernel::dispatch::SyscallDispatcher,
    production_image: Option<&[u8]>,
    inventory: std::sync::Arc<dyn carrick_hal::PhysicalFrameInventory>,
) -> (Cpl0Carrier, carrick_kernel::kernel::KernelContext) {
    let image = prepare_x86_elf(program).expect("x86 ELF program");
    let extent =
        Cpl0Carrier::initial_extent_bytes_for(&image, &[], &[]).expect("bounded initial extent");
    let ipc = carrick_kernel::kernel::continuation::ipc::host_window_backing(dispatcher);
    let mut carrier = match production_image {
        Some(image) => Cpl0Carrier::boot_production_image(inventory, image, extent, ipc),
        None => Cpl0Carrier::boot_production(inventory, extent, ipc),
    }
    .expect("production KVM image");
    let root = dispatcher.capture_one_task_context().expect("issued root");
    {
        let owner = root.kernel().ipc().expect("IPC owner");
        root.resources()
            .files()
            .publish_ipc(
                owner,
                carrick_kernel::kernel::objects::IpcTableMapBinding::Retained(
                    carrier.ipc_table_map().expect("retained descriptor map"),
                ),
            )
            .expect("publish exact table");
    }
    root.kernel()
        .bind_initial_birth_source(
            carrier
                .birth_serial_source()
                .expect("stopped carrier source"),
        )
        .expect("bind initial carrier birth and MM source");
    carrier
        .bind_initial_task_identity(InitialTaskBinding {
            task: root.task().key(),
            mm: carrick_hal::MmGeneration::new(root.shared().mm().id().nonzero()),
            thread: carrick_sched_core::ThreadIdentity {
                tid: carrick_el1_abi::El1TaskId::from_linux_tid(root.thread().key().tid.raw())
                    .raw(),
                serial: root.thread().key().serial.raw(),
                mm: 0,
                file_table: root.resources().files().id().raw(),
                generation: carrick_kernel::kernel::objects::ExecutionGeneration::INITIAL.raw(),
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity,
                lifecycle_page: 0,
                control_slot: 0,
            },
            visible: carrick_vmm_kvm::cpl0_boot::VisibleRootIdentity::of_namespace(
                carrick_kernel::namespace::pid::ns_visible_task_pid(root.task()),
                carrick_kernel::namespace::pid::ns_visible_thread_tid(root.thread()),
            )
            .expect("issued root namespace identity"),
        })
        .expect("bind issued root");
    carrier
        .load_guest_mm(&image, &[], &[], InitialReservationLimits::UNLIMITED)
        .expect("initial guest MM");
    configure(&mut carrier);
    (carrier, root)
}

/// Assemble one `tests/fixtures` guest source into a static ELF.
#[allow(dead_code)]
pub fn assemble_fixture(name: &str, flags: &[&str]) -> Vec<u8> {
    let dir = tempfile::tempdir().expect("fixture directory");
    let output = dir.path().join("guest");
    let source = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    let compiled = std::process::Command::new("timeout")
        .args([
            "10",
            "cc",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,--build-id=none",
        ])
        .args(flags)
        .arg(source)
        .arg("-o")
        .arg(&output)
        .output()
        .expect("assemble native witness");
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    std::fs::read(output).expect("fixture ELF")
}

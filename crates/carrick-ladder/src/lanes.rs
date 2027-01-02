//! Which lane has which planted mistakes. `docs/design/DESIGN.md`, section 8, says what a lane is.
use carrick_wire::Planted;
use std::collections::BTreeSet;

/// Work that goes on beside the others for good, with its own code, tests and mistakes.
#[derive(Clone, Copy, Debug)]
pub struct Lane {
    pub name: &'static str,
    /// Whole crates, as `crate_name`, or single lists of a crate that several lanes share, as `crate_name::list`.
    pub owns: &'static [&'static str],
}

/// Whoever adds a list to a crate that is shared adds it here too. The runner says so if nobody did.
pub const LANES: &[Lane] = &[
    Lane {
        name: "core",
        owns: &[
            "carrick",
            "carrick_bare",
            "carrick_cpu_arm64",
            "carrick_cpu_model",
            "carrick_cpu_x86",
            "carrick_d",
            "carrick_guest_linux::about",
            "carrick_guest_linux::args",
            "carrick_guest_linux::chain",
            "carrick_guest_linux::clock",
            "carrick_guest_linux::door",
            "carrick_guest_linux::exec",
            "carrick_guest_linux::family",
            "carrick_guest_linux::farewell",
            "carrick_guest_linux::futex",
            "carrick_guest_linux::launch",
            "carrick_guest_linux::linux",
            "carrick_guest_linux::load",
            "carrick_guest_linux::machine",
            "carrick_guest_linux::turns",
            "carrick_guest_linux::memory",
            "carrick_guest_linux::prctl",
            "carrick_guest_linux::pidfd",
            "carrick_guest_linux::process",
            "carrick_guest_linux::regs",
            "carrick_guest_linux::rseq",
            "carrick_guest_linux::signal",
            "carrick_guest_linux::signalfd",
            "carrick_guest_linux::timers",
            "carrick_guest_linux::sleep",
            "carrick_guest_linux::sockets",
            "carrick_guest_linux::start",
            "carrick_guest_linux::streams",
            "carrick_guest_linux::told",
            "carrick_guest_linux::usage",
            "carrick_guest_linux::users",
            "carrick_hvf",
            "carrick_inspect",
            "carrick_frames",
            "carrick_kernel",
            "carrick_kvm",
            "carrick_ladder",
            "carrick_linux_abi",
            "carrick_look",
            "carrick_machine",
            "carrick_mem",
            "carrick_net",
            "carrick_sync",
            "carrick_toy",
            "carrick_wire",
            "loom",
        ],
    },
    Lane {
        name: "soft",
        owns: &["carrick_soft", "carrick_soft_arm64", "carrick_soft_x86"],
    },
    Lane {
        name: "files",
        owns: &[
            "carrick_files",
            "carrick_linux",
            "carrick_oci",
            "carrick_pack",
            "carrick_guest_linux::at_file",
            "carrick_guest_linux::attributes",
            "carrick_guest_linux::bell",
            "carrick_guest_linux::change",
            "carrick_guest_linux::counter",
            "carrick_guest_linux::descriptors",
            "carrick_guest_linux::devices",
            "carrick_guest_linux::epoll",
            "carrick_guest_linux::eventfd",
            "carrick_guest_linux::fifo",
            "carrick_guest_linux::file_locks",
            "carrick_guest_linux::file_systems",
            "carrick_guest_linux::files",
            "carrick_guest_linux::folders",
            "carrick_guest_linux::links",
            "carrick_guest_linux::listed",
            "carrick_guest_linux::mounting",
            "carrick_guest_linux::moves",
            "carrick_guest_linux::names",
            "carrick_guest_linux::node",
            "carrick_guest_linux::open",
            "carrick_guest_linux::paths",
            "carrick_guest_linux::pipe",
            "carrick_guest_linux::proc",
            "carrick_guest_linux::read",
            "carrick_guest_linux::write",
            "carrick_guest_linux::write_file",
            "carrick_guest_linux::memfd",
            "carrick_guest_linux::room",
        ],
    },
];

/// `crate_name` for a crate's only list, or `crate_name::list`.
fn list_of(mistake: &Planted) -> String {
    mistake.list.replacen("::mistakes", "", 1)
}
fn crate_of(list: &str) -> &str {
    list.split_once("::").map_or(list, |(krate, _)| krate)
}

impl Lane {
    /// Is this list the lane's, by itself or with its whole crate?
    fn has(&self, list: &str) -> bool {
        self.owns.contains(&list) || self.owns.contains(&crate_of(list))
    }
    /// What a change in this lane can lose: what its code can do wrong, and what the tests in its crates have to
    /// notice. A test can stop noticing when only the test changes.
    pub fn plants(&self, mistake: &Planted) -> bool {
        let package = |test: &str| test.split(' ').next().map(|p| p.replace('-', "_"));
        self.has(&list_of(mistake))
            || (mistake.tests.iter())
                .filter_map(|witness| package(witness.test))
                .any(|package| self.owns.contains(&package.as_str()))
    }
}

/// The lists that aren't in exactly one of the lanes. Nobody would plant those of no lane before a landing does.
pub fn misplaced(lanes: &[Lane], all: &[Planted]) -> Vec<String> {
    let lists: BTreeSet<String> = all.iter().map(list_of).collect();
    lists
        .iter()
        .filter_map(|list| {
            let has = lanes.iter().filter(|lane| lane.has(list));
            let names: Vec<_> = has.map(|lane| lane.name).collect();
            match names[..] {
                [_] => None,
                [] => Some(format!("no lane has the mistakes of {list}")),
                _ => Some(format!(
                    "{} have the mistakes of {list}",
                    names.join(" and ")
                )),
            }
        })
        .collect()
}

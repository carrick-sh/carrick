//! A trial, never to land: the yardstick's programs of 3.5 and 3.7 on carrick, beside their records.
use carrick::{Machine, System};
use carrick_ladder::{
    early::SLICES,
    native::early_record_path,
    programs::{TargetArch, committed_bytes},
    run,
    yardstick::{self, What},
};
use carrick_linux::{About, Contents, Image, Mode, Packer, TreePath, WallTime};
use std::sync::Arc;

fn packed(arch: TargetArch) -> Image {
    let mut packer = Packer::new();
    let root = About {
        user: carrick_linux::Uid(0),
        group: carrick_linux::Gid(0),
        mode: Mode(0o755),
        modified: WallTime(yardstick::WRITTEN as i64 * 1_000_000_000),
    };
    packer.folder(&TreePath::new("/").unwrap(), root).unwrap();
    for one in yardstick::entries(arch).unwrap() {
        let at = |path: &[u8]| TreePath::new([b"/", path].concat()).unwrap();
        let path = at(&one.path);
        let about = About { user: one.owner.0, group: one.owner.1, mode: one.mode, ..root };
        let done = match one.what {
            What::Folder => packer.folder(&path, about),
            What::File(bytes) => packer.file(&path, about, Contents::Here(bytes)),
            What::Link(to) => packer.link(&path, about, &to),
            What::Same(first) => packer.same_file(&path, &at(&first)),
        };
        done.unwrap_or_else(|why| panic!("{}: {why:?}", String::from_utf8_lossy(&one.path)));
    }
    for name in ["escape", "first_file", "lists", "mapfile", "paths", "readfile", "readonly", "reads_input", "scripts", "starts", "whatfiles"] {
        let spec = carrick_ladder::early::all().find(|spec| spec.name == name).unwrap();
        let bytes = committed_bytes(spec, arch).unwrap();
        packer.file(&TreePath::new(format!("/{name}")).unwrap(), root, Contents::Here(bytes)).unwrap();
    }
    Image::of(packer).unwrap()
}
#[test]
fn trial() {
    let arch = TargetArch::host().unwrap();
    let image = packed(arch);
    let file = Arc::new(image.file().try_clone().unwrap());
    let wanted = std::env::var("CASES").unwrap_or_default();
    let mut bad = Vec::new();
    for case in SLICES.iter().flat_map(|early| early.cases(arch)) {
        if !wanted.split_whitespace().any(|name| name == case.name) { continue }
        let kernel = System::from_kernel_file(carrick_bare::build_kernel("carrick-ladder", "kernel-test"));
        let machine = Machine::builder(kernel).cpus(2).memory(256 << 20).start(std::time::Duration::from_secs(60)).unwrap();
        let mut launch = run::launch_case(case);
        launch.image = Some(file.clone());
        let output = machine.run(launch).unwrap().wait_with_output().unwrap();
        println!("{}: {:?}", case.name, output.end);
        let record = std::fs::read_to_string(early_record_path(case.name, arch)).unwrap();
        let record: serde_json::Value = serde_json::from_str(&record).unwrap();
        let record = record["stdout"].as_str().unwrap_or("no text").to_owned();
        let said = String::from_utf8_lossy(&output.stdout.bytes).into_owned();
        std::fs::write(format!("/tmp/lane/t37/{}.ours", case.name), &said).unwrap();
        std::fs::write(format!("/tmp/lane/t37/{}.linux", case.name), &*record).unwrap();
        if said != &*record { bad.push(case.name) }
        let counts = machine.shutdown_counted(std::time::Duration::ZERO).unwrap();
        println!("  {counts:?}");
    }
    assert!(bad.is_empty(), "{bad:?}")
}

#[test]
fn official() {
    use carrick_ladder::images::Official;
    let arch = TargetArch::host().unwrap();
    for (which, name) in [(Official::Debian, "debian-lists"), (Official::Alpine, "alpine-lists")] {
        let archive = which.archive(arch).unwrap();
        let mut packer = Packer::new();
        let mut tar = tar::Archive::new(std::fs::File::open(archive).unwrap());
        let mut links = Vec::new();
        for entry in tar.entries().unwrap() {
            let mut entry = entry.unwrap();
            let at = |path: &[u8]| {
                let path = path.strip_prefix(b"./").unwrap_or(path);
                let path = path.strip_suffix(b"/").unwrap_or(path);
                let path = if path == b"." { &b""[..] } else { path };
                TreePath::new([b"/", path].concat()).unwrap()
            };
            let path = at(&entry.path_bytes());
            let head = entry.header().clone();
            let about = About {
                user: carrick_linux::Uid(head.uid().unwrap() as u32),
                group: carrick_linux::Gid(head.gid().unwrap() as u32),
                mode: Mode(head.mode().unwrap() & 0o7777),
                modified: WallTime(head.mtime().unwrap() as i64 * 1_000_000_000),
            };
            use tar::EntryType as T;
            match head.entry_type() {
                T::Directory => packer.folder(&path, about).unwrap(),
                T::Symlink => packer.link(&path, about, &entry.link_name_bytes().unwrap()).unwrap(),
                T::Link => links.push((path, at(&entry.link_name_bytes().unwrap()))),
                T::Regular => {
                    let mut bytes = Vec::new();
                    std::io::Read::read_to_end(&mut entry, &mut bytes).unwrap();
                    packer.file(&path, about, Contents::Here(bytes)).unwrap()
                }
                other => println!("left out: {path:?} {other:?}"),
            }
        }
        for (path, first) in links { packer.same_file(&path, &first).unwrap() }
        let image = Image::of(packer).unwrap();
        let case = SLICES.iter().flat_map(|early| early.cases(arch)).find(|case| case.name == name).unwrap();
        let kernel = System::from_kernel_file(carrick_bare::build_kernel("carrick-ladder", "kernel-test"));
        let machine = Machine::builder(kernel).cpus(2).memory(256 << 20).start(std::time::Duration::from_secs(60)).unwrap();
        let mut launch = run::launch_case(case);
        launch.image = Some(Arc::new(image.file().try_clone().unwrap()));
        let began = std::time::Instant::now();
        let output = machine.run(launch).unwrap().wait_with_output().unwrap();
        println!("{name}: {:?} after {:?}", output.end, began.elapsed());
        let record = std::fs::read_to_string(early_record_path(case.name, arch)).unwrap();
        let record: serde_json::Value = serde_json::from_str(&record).unwrap();
        std::fs::write(format!("/tmp/lane/t37/{name}.ours"), &output.stdout.bytes).unwrap();
        println!("  linux {} {}", record["stdout_bytes"], record["stdout_sha256"]);
        println!("  ours  {} {}", output.stdout.bytes.len(), carrick_ladder::native::sha256_hex(&output.stdout.bytes));
        machine.shutdown_counted(std::time::Duration::ZERO).unwrap();
    }
}

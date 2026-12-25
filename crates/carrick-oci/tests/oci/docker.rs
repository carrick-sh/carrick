//! Asks the Docker of this machine what it makes of our layers, and compares that with the record in `docker/`.
//!
//! Whoever changes a rule makes the record again, on any machine with Docker and Python:
//! `cargo test -p carrick-oci --test oci docker:: -- --ignored`. It says where the new one is.
use super::{
    packed::{list_packed, without_ours},
    registry::Folder,
    rules::{Rule, rules},
    tree::list,
    *,
};
use carrick_oci::{Digest, TreeLimits};
use serde_json::json;
use std::{
    fmt::Write as _,
    fs::{self, File},
    path::Path,
    process::{Command, Output, Stdio},
};

/// What Docker puts into each container, whatever its image has.
const DOCKERS_OWN: [&str; 11] = [
    ".dockerenv",
    "dev",
    "dev/console",
    "dev/pts",
    "dev/shm",
    "etc",
    "etc/hostname",
    "etc/hosts",
    "etc/mtab",
    "etc/resolv.conf",
    "proc",
];

fn docker(args: &[&str]) -> Command {
    let mut docker = Command::new("docker");
    docker.args(args);
    docker
}
fn said(out: Output) -> Result<String, String> {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_owned();
    if out.status.success() {
        Ok(text(&out.stdout))
    } else {
        Err(text(&out.stderr))
    }
}

/// Loads an image into Docker, starts nothing, and lists the files that a container of it has.
fn ask(folder: &Path, rule: &Rule) -> Result<Vec<String>, String> {
    let dir = folder.join(rule.name);
    fs::create_dir(&dir).unwrap();
    let ids: Vec<_> = rule
        .tars
        .iter()
        .map(|tar| Digest::of(tar).to_string())
        .collect();
    let names: Vec<_> = (0..ids.len()).map(|n| format!("{n}.tar")).collect();
    for (name, tar) in names.iter().zip(&rule.tars) {
        fs::write(dir.join(name), tar).unwrap();
    }
    let tag = format!("carrick-rules/{}:1", rule.name);
    let settings = json!({"architecture": "amd64", "os": "linux", "config": {"Cmd": ["/x"]},
        "rootfs": {"type": "layers", "diff_ids": ids}});
    fs::write(dir.join("settings.json"), settings.to_string()).unwrap();
    let manifest = json!([{"Config": "settings.json", "RepoTags": [tag], "Layers": names}]);
    fs::write(dir.join("manifest.json"), manifest.to_string()).unwrap();
    let all = dir.join("image.tar");
    let mut packer = Command::new("tar");
    packer.arg("-C").arg(&dir).arg("-cf").arg(&all);
    let packed = packer
        .args(["manifest.json", "settings.json"])
        .args(&names)
        .status();
    assert!(packed.unwrap().success());

    let load = docker(&["load", "-q"])
        .stdin(File::open(&all).unwrap())
        .output();
    said(load.unwrap())?;
    let id = docker(&["create", "--platform", "linux/amd64", &tag]).output();
    let id = match said(id.unwrap()) {
        Ok(id) => id,
        // A Docker with containerd's store may take an image that it can't unpack.
        Err(why) => {
            said(docker(&["rmi", &tag]).output().unwrap()).unwrap();
            return Err(why);
        }
    };
    let mut export = docker(&["export", &id])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/oci/docker/list.py");
    let list = Command::new("python3")
        .arg("-I")
        .arg(script)
        .stdin(export.stdout.take().unwrap())
        .output();
    assert!(export.wait().unwrap().success());
    said(docker(&["rm", &id]).output().unwrap()).unwrap();
    said(docker(&["rmi", &tag]).output().unwrap()).unwrap();
    let list = said(list.unwrap()).unwrap();
    let ours = list.lines().filter(|line| {
        let name = line.rsplit(' ').next().unwrap();
        !DOCKERS_OWN.contains(&name) && name != "sys"
    });
    Ok(ours.map(new).collect())
}

/// Docker gives a folder that nobody names the time at which it unpacks.
fn new(line: &str) -> String {
    let mut words: Vec<_> = line.split(' ').collect();
    let time = words[3].parse::<u64>().unwrap();
    // Nothing in the rules has a time in these years.
    if (1_700_000_000..5_000_000_000).contains(&time) {
        words[3] = "new";
    }
    words.join(" ")
}

/// The end of an error. The first words are of the client, and a path of the host may be in there, with a number that is
/// another one each time.
fn short(why: &str) -> String {
    let why = why.lines().last().unwrap_or_default();
    let long = why.chars().count().saturating_sub(60);
    let why: String = why.chars().skip(long).collect();
    let number = |way: &str| {
        let (_, rest) = why.split_once(way)?;
        let rest = rest.trim_start_matches(|it: char| it.is_ascii_digit());
        Some(rest.strip_prefix("/fs").unwrap_or(rest).to_owned())
    };
    let path = number("-mount").or_else(|| number("/snapshots/"));
    path.map_or(why.clone(), |rest| format!("...{rest}"))
}

#[test]
fn an_error_of_dockers_has_no_number_that_changes() {
    let same = |why: &str, wanted: &str| assert_eq!(short(why), wanted);
    let mount =
        "failed to extract: openat /var/lib/containerd/tmpmounts/containerd-mount2682591355/f";
    same(
        &format!("{mount}: not a directory"),
        ".../f: not a directory",
    );
    let link = "link /var/lib/docker/io.containerd.snapshotter.v1.overlayfs/snapshots/416/fs/h";
    let nothing = "no such file or directory";
    same(
        &format!("{link}: {nothing}"),
        ".../h: no such file or directory",
    );
    same("first line\nlast line", "last line");
}

#[test]
#[ignore = "it needs Docker on this machine"]
fn docker_still_does_the_same() {
    // How it unpacks a layer is the store's and the kernel's doing, and all of that is in here.
    let about = "{{.ServerVersion}} with {{.Driver}} {{.DriverStatus}}";
    let version = docker(&["info", "-f", about]).output();
    let mut text = format!(
        "# What Docker {} makes of the layers in `rules.rs`. `docker.rs` says how to make this list.\n",
        said(version.unwrap()).unwrap()
    );
    let folder = Folder::new();
    for rule in rules() {
        writeln!(text, "= {}", rule.name).unwrap();
        match ask(folder.path(), &rule) {
            Ok(lines) => lines
                .iter()
                .for_each(|line| writeln!(text, "{line}").unwrap()),
            Err(why) => writeln!(text, "refused: {}", short(&why)).unwrap(),
        }
    }
    let new = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rules.txt");
    fs::write(&new, &text).unwrap();
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/oci/docker/rules.txt");
    let record = fs::read_to_string(here).unwrap_or_default();
    assert!(
        record == text,
        "Docker does something else now: {}",
        new.display()
    );
}

/// Debian 13 and Alpine 3.22, on both CPUs. `lists.sh` has made Docker's lists. The images are those that the first line
/// of each list names. The registry is Amazon's copy of Docker's own, which answers more often.
#[test]
#[ignore = "it asks a registry on the internet"]
fn every_file_is_as_docker_shows_it() {
    let images = [
        "alpine-3.22-amd64",
        "alpine-3.22-arm64",
        "debian-13-amd64",
        "debian-13-arm64",
    ];
    std::thread::scope(|scope| {
        images
            .map(|name| scope.spawn(move || compare(name)))
            .map(|it| it.join().unwrap())
    });
}
fn compare(name: &str) {
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/oci/docker");
    let text = fs::read_to_string(here.join(format!("{name}.txt"))).unwrap();
    let mut record = text.lines();
    let first = record.next().unwrap();
    let image = first.split(' ').find(|it| it.contains("@sha256:")).unwrap();
    let platform = if name.ends_with("amd64") {
        Platform::Amd64
    } else {
        Platform::Arm64
    };
    let folder = Folder::new();
    let store = Store::open(folder.path()).unwrap();
    let from = format!("public.ecr.aws/docker/library/{image}")
        .parse()
        .unwrap();
    let image = store
        .pull(&from, platform, &Limits::default(), &mut on)
        .unwrap();
    let tree = image.tree(&TreeLimits::default(), &mut on).unwrap();
    let ours = list(&tree);
    let theirs: Vec<_> = record.collect();
    for (ours, theirs) in ours.iter().zip(&theirs) {
        assert_eq!(ours, theirs, "{name}");
    }
    assert_eq!(ours.len(), theirs.len(), "{name}");
    println!("{name}: {} names are as in Docker's list", ours.len());
    // The same once more, out of the packed file. Four files there are carrick's own.
    let theirs: Vec<_> = theirs.into_iter().map(str::to_owned).collect();
    let packed = list_packed(&image.packed(&TreeLimits::default(), &mut on).unwrap());
    let packed = without_ours(packed, &theirs);
    let theirs = without_ours(theirs.clone(), &theirs);
    for (ours, theirs) in packed.iter().zip(&theirs) {
        assert_eq!(ours, theirs, "{name}, packed");
    }
    assert_eq!(packed.len(), theirs.len(), "{name}, packed");
}

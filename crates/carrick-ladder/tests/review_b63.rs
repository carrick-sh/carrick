#![cfg(target_os = "linux")]
use carrick::{LaunchSpec, Machine, Stdio, System};
use carrick_bare::build_kernel;
use carrick_ladder::{programs::Case, run::{launch_case, watched}};
use carrick_linux::{About, Contents, Gid, Image, Mode, Packer, Program, TreePath, Uid, WallTime};
use std::{ffi::CString, fs, sync::Arc, time::Duration};
const ASK: &str = "/var/tmp/rb63/ask";
fn text(s: &str) -> CString { CString::new(s).unwrap() }
fn runs(cpus: u32, program: &str, args: &[&str]) -> String {
    let about = About { user: Uid(0), group: Gid(0), mode: Mode(0o755), modified: WallTime(0) };
    let bytes = fs::read(format!("{ASK}/{program}")).unwrap();
    let mut packer = Packer::new();
    packer.file(&TreePath::new("/f").unwrap(), about, Contents::Here(vec![b'x'; 10000])).unwrap();
    packer.file(&TreePath::new("/p").unwrap(), about, Contents::Here(bytes.clone())).unwrap();
    let image = Image::of(packer).unwrap();
    let kernel = System::from_kernel_file(build_kernel("carrick-ladder", "kernel-test"));
    let machine = watched(Machine::builder(kernel).cpus(cpus).memory(256 << 20).start(Duration::from_secs(60)).unwrap());
    let mut all = vec![text("/start")]; all.extend(args.iter().map(|a| text(a)));
    let like = launch_case(&Case::plain("hello"));
    let spec: LaunchSpec = Program { path: text("/start"), file: bytes, args: all, ..Program::default() }.into();
    let spec = LaunchSpec { image: Some(Arc::new(image.file().try_clone().unwrap())), stdout: like.stdout, stderr: like.stderr, ..spec };
    let output = machine.run(spec).unwrap().wait_with_output().unwrap();
    println!("{cpus} CPUs, {program}: {:?}", output.end);
    let out = String::from_utf8_lossy(&output.stdout.bytes).into_owned();
    println!("{out}{}", String::from_utf8_lossy(&output.stderr.bytes));
    println!("{:?}", machine.shutdown_counted(Duration::ZERO).map(|_| "clean").map_err(|e| format!("{e:?}")));
    out
}
#[test]
fn places() {
    let linux = fs::read_to_string(format!("{ASK}/linux.txt")).unwrap();
    let bad: Vec<_> = [1, 2, 4].into_iter().filter(|c| runs(*c, "p", &["/f", "/start"]) != linux).collect();
    assert!(bad.is_empty(), "{bad:?}");
}
#[test]
fn killed() { for cpus in [1, 2, 4] { runs(cpus, "k", &["8"]); } }

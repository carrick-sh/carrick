//! A trial.
use std::process::{Command, ExitCode};
fn main() -> ExitCode {
    let script = r#"
P=$(echo "$*" | grep -o '[0-9]' | head -1); [ "$P" -le 3 ] || { echo "nothing to do in part $P"; exit 0; }
lscpu | grep 'Model name'; N=$PWD; F=a_fork_gives_back_every_frame
git config --global --add safe.directory '*' || true
make() { # name, moved, patches...
 D=/tmp/$1; cp -r $N $D; cd $D; rm -rf target; n=$1; moved=$2; shift 2
 sed -i 's/a_fork_gives_back_every_frame", 1_000/a_fork_gives_back_every_frame", 100/' crates/carrick-ladder/tests/shared.rs
 for p in "$@"; do case $p in mend) patch -s -p1 < trial.patch || echo PATCH FAILED;; machine) printf '\n[profile.dev.package.carrick-machine]\nopt-level = 3\n' >> Cargo.toml;; esac; done
 [ $moved = 0 ] || printf '\n#[used]\nstatic MOVES: [core::sync::atomic::AtomicU8; 4096] = [const { core::sync::atomic::AtomicU8::new(1) }; 4096];\n' >> crates/carrick-ladder/kernel/memory.rs
 b=$(date +%s.%N); cargo test --locked -p carrick-ladder --test shared --no-run > /tmp/$n.b 2>&1 || tail -30 /tmp/$n.b; e=$(date +%s.%N)
 echo "BUILT $n in $(echo "$e - $b" | bc)"; X=$(sed -n 's/.*(\(.*\))$/\1/p' /tmp/$n.b | tail -1); echo $D/$X | sed "s,$D//,/," > /tmp/$n.x; cd $N; }
make before 0; make mended 0 mend; make both 0 mend machine
make before1 1; make mended1 1 mend; make both1 1 mend machine
go() { (cd /tmp/$1/crates/carrick-ladder; b=$(date +%s.%N); timeout 90 $(cat /tmp/$1.x) --exact $F --nocapture > /tmp/o 2>&1; r=$?; e=$(date +%s.%N); echo "GO $2 $1 rc=$r $(echo "$e - $b" | bc)"); }
for r in 0 1 2 3; do for v in before mended both before1 mended1 both1; do go $v $r; done; done
"#;
    let end = Command::new("bash")
        .args(["-c", script, "trial"])
        .args(std::env::args().skip(1))
        .status()
        .unwrap();
    if end.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

//! A trial.
use std::process::{Command, ExitCode};
fn main() -> ExitCode {
    let script = r#"
lscpu | grep 'Model name'
N=$PWD; F=a_fork_gives_back_every_frame
fewer() { sed -i 's/a_fork_gives_back_every_frame", 1_000/a_fork_gives_back_every_frame", 100/' crates/carrick-ladder/tests/shared.rs; }
fewer
exe() { b=$(date +%s.%N); D=$1; shift; CARGO_TARGET_DIR=$D cargo test --locked "$@" -p carrick-ladder --test shared --no-run > /tmp/b 2>&1 || cat /tmp/b >&2; e=$(date +%s.%N); echo "BUILT $D in $(echo "$e - $b" | bc) with $*" >&2; sed -n 's/.*(\(.*\))$/\1/p' /tmp/b | tail -1; }
A=$(exe /tmp/a); B=$(exe /tmp/b1 --release)
M=$(exe /tmp/m --config profile.dev.package.carrick-machine.opt-level=3)
G=$(exe /tmp/g --config profile.dev.package.carrick-soft-arm64.codegen-units=1 --config profile.dev.package.carrick-soft.codegen-units=1)
git init -q /tmp/old && cd /tmp/old && git fetch -q --depth 1 https://github.com/carrick-sh/carrick 01d40f3e564f3a5b54d7840c043467ab8cdb3c2f && git checkout -q FETCH_HEAD
fewer
C=$(exe /tmp/c)
cd $N
go() { (cd $2/crates/carrick-ladder; b=$(date +%s.%N); timeout 70 $3 --exact $F --nocapture > /tmp/o 2>&1; r=$?; e=$(date +%s.%N); echo "GO $1 rc=$r $(echo "$e - $b" | bc)"); }
for i in 1 2; do go dev $N $A; go release $N $B; go machine3 $N $M; go units1 $N $G; go morning /tmp/old $C; done
(sudo apt-get install -y -q linux-tools-common linux-tools-$(uname -r) || true) > /dev/null 2>&1
sudo sysctl kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0 > /dev/null
cd $N/crates/carrick-ladder
for x in "$A" "$B" "$C"; do echo "PERF $x"; perf record -e cpu-clock -F 499 -o /tmp/p.data -- timeout 7 $x --exact $F > /dev/null 2>&1; perf report -i /tmp/p.data --no-children --stdio -F overhead,dso 2>/dev/null | grep -v '^$' | grep -v '^#' | head -5; perf report -i /tmp/p.data --no-children --stdio --percent-limit 0.7 -F overhead,sym 2>/dev/null | grep -v '^$' | grep -v '^#' | head -40; done
"#;
    let end = Command::new("bash").args(["-c", script]).status().unwrap();
    if end.success() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

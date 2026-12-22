"""One mutant per claim of PR 2. Runs in the ../mut worktree."""
import subprocess,sys,re,glob,os
W='/var/lib/carrick-conductor/mut'; L='/var/tmp/4372/mut-pr2'
RT='crates/carrick-el1-linux/src/native_process_runtime.rs'
SV='crates/carrick-el1-linux/src/native_process_runtime/service.rs'
TM='crates/carrick-core/src/terminal.rs'
RECHECK='''        self.remove_thread_identity(tid);
        if self.lifecycle_admission_settled().is_err() {
            self.run_failure = Some(NativeFailure::Quarantined.run_failure_reason().at_caller());
        }
'''
M=[
('no-install','crates/carrick-x86-cpl0/src/exec_successor.rs',"""        self.machine.install_context(successor);
""","",'x86'),
('install-predecessor','crates/carrick-x86-cpl0/src/exec_successor.rs',"self.machine.install_context(successor);","self.machine.install_context(predecessor);",'x86'),
('install-before-settle','crates/carrick-x86-cpl0/src/exec_successor.rs',"""        let settled = self
            .machine
            .cross_settle(predecessor_mm, successor_mm, effects);
        self.machine.install_context(successor);
""","""        self.machine.install_context(successor);
        let settled = self
            .machine
            .cross_settle(predecessor_mm, successor_mm, effects);
""",'x86'),
('install-only-if-settled','crates/carrick-x86-cpl0/src/exec_successor.rs',"""        self.machine.install_context(successor);
""","""        if settled {
            self.machine.install_context(successor);
        }
""",'x86'),
('settle-refusal-ignored','crates/carrick-x86-cpl0/src/exec_successor.rs',"""        settled.then_some(()).ok_or(NativeProcessError::Quarantined)
""","""        let _ = settled;
        Ok(())
""",'x86'),
('status-lost',RT,"Ok(NativeResume::Left(None)) => Ok(NativeResume::Left(self.take_root_exit())),","Ok(NativeResume::Left(None)) => Ok(NativeResume::Left(None)),",'el1'),
('kill-ignored',SV,"""            if settled.retract_exec_cancellation(page).is_err() {
                return Ok(self.retire_lost_exec_race());
            }
""","            let _ = settled.retract_exec_cancellation(page);\n",'el1'),
]
def sh(c,log,cwd=W):
    with open(log,'w') as f: return subprocess.run(c,shell=True,cwd=cwd,stdout=f,stderr=subprocess.STDOUT).returncode
only=sys.argv[1:]
subprocess.run(['git','checkout','-q','--detach','fix/4358-exec-commit-kill'],cwd=W,check=True)
assert not subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],cwd=W)
for name,path,old,new,kind in [('baseline',None,None,None,'el1')]+M:
    if only and name not in only: continue
    if path:
        p=f'{W}/{path}'; s=open(p).read(); assert s.count(old)==1,(name,s.count(old)); open(p,'w').write(s.replace(old,new))
    try:
        if kind=='x86':
            rc=sh('cargo test --locked -p carrick-x86-cpl0 --lib',f'{L}/{name}.log'); log=f'{L}/{name}.log'
        elif kind=='core':
            rc=sh('cargo test --locked -p carrick-core --lib terminal::',f'{L}/{name}.log'); log=f'{L}/{name}.log'
        else:
            b=sh('cargo test --locked -p carrick-el1-linux --lib --no-run',f'{L}/{name}.build')
            if b: print(name,'BUILD FAILED',flush=True); continue
            B=re.search(r'\((target/debug/deps/carrick_el1_linux-\w+)\)',open(f'{L}/{name}.build').read()).group(1)
            log=f'{L}/{name}.log'
            rc=sh(f'timeout 120 {W}/{B} --skip serial_host',log,cwd=f'{W}/crates/carrick-el1-linux')
        t=open(log,errors='replace').read()
        failed=sorted(set(re.findall(r'^test (\S+) .*FAILED$',t,re.M)))
        print(name,'rc',rc,'KILLED' if rc else 'SURVIVED',re.findall(r'^test result.*',t,re.M),flush=True)
        for f in failed: print('   ',f.split('::')[-1],flush=True)
    finally:
        if path: subprocess.run(['git','restore','--',path],cwd=W,check=True)

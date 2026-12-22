"""One mutant per claim of PR 1. Runs in the ../mut worktree."""
import subprocess,sys,re,glob,os
W='/var/lib/carrick-conductor/mut'; L='/var/tmp/4372/mut'
RT='crates/carrick-el1-linux/src/native_process_runtime.rs'
SV='crates/carrick-el1-linux/src/native_process_runtime/service.rs'
TM='crates/carrick-core/src/terminal.rs'
RECHECK='''        self.remove_thread_identity(tid);
        if self.lifecycle_admission_settled().is_err() {
            self.run_failure = Some(NativeFailure::Quarantined.run_failure_reason().at_caller());
        }
'''
M=[
('counts-only',RT,"others == OtherMembers::Gone && custody.exec_counts_drained(page, receipts)","{ let _ = others; custody.exec_counts_drained(page, receipts) }",'el1'),
('no-recheck',RT,RECHECK,"        self.remove_thread_identity(tid);\n",'el1'),
('recheck-before-row',RT,RECHECK,'''        if self.lifecycle_admission_settled().is_err() {
            self.run_failure = Some(NativeFailure::Quarantined.run_failure_reason().at_caller());
        }
        self.remove_thread_identity(tid);
''','el1'),
('wake-unready',RT,'''        if !ready {
            return Ok(None);
        }
        Ok(graph''','''        let _ = ready;
        Ok(graph''','el1'),
('receipt-not-gone',RT,'''                        core::ptr::eq(member.control.control(), caller)
                            || member.host_receipt_returned(page)''','''                        { let _ = page; core::ptr::eq(member.control.control(), caller) }''','el1'),
('no-fold',SV,"let fold_wakes = registry.fold_host_receipts(self.runtime, self.key);\n        if !fold_wakes.is_empty() {\n            self.publish_signal_wakes(fold_wakes)?;\n        }\n        registry","registry",'el1'),
('graph-unchecked',RT,"if members.len() != 1 || members[0].record != record {","if members.is_empty() {",'el1'),
('graph-count-only',RT,"if members.len() != 1 || members[0].record != record {","if members.len() != 1 {",'el1'),
('graph-caller-only',RT,"if members.len() != 1 || members[0].record != record {","if members.is_empty() || members[0].record != record {",'el1'),
('foreign-proof',TM,"if alone.process != self.identity.task || !self.exec_counts_drained(page, &receipts) {","if !self.exec_counts_drained(page, &receipts) {",'core'),
('counts-unchecked',TM,"if alone.process != self.identity.task || !self.exec_counts_drained(page, &receipts) {","let _ = (page, &receipts); if alone.process != self.identity.task {",'core'),
('any-row',TM,"(filed == [caller]).then_some(Self {","filed.contains(&caller).then_some(Self {",'core'),
]
def sh(c,log,cwd=W):
    with open(log,'w') as f: return subprocess.run(c,shell=True,cwd=cwd,stdout=f,stderr=subprocess.STDOUT).returncode
only=sys.argv[1:]
subprocess.run(['git','checkout','-q','--detach','fix/4372-exec-sibling-wait'],cwd=W,check=True)
assert not subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],cwd=W)
for name,path,old,new,kind in [('baseline',None,None,None,'el1')]+M:
    if only and name not in only: continue
    if path:
        p=f'{W}/{path}'; s=open(p).read(); assert s.count(old)==1,(name,s.count(old)); open(p,'w').write(s.replace(old,new))
    try:
        if kind=='core':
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

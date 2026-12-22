import subprocess, os, sys
ROOT=os.path.abspath(os.path.join(os.path.dirname(__file__),'../..'))
B='crates/carrick-wire/src/bytes.rs'; L='crates/carrick-machine/src/loader.rs'; R='crates/carrick-wire/src/racy.rs'
doc=['cargo','test','--locked','-p','carrick-wire','--doc']
racy=['timeout','60','cargo','test','--locked','-p','carrick-wire','--test','racy']
load=['cargo','test','--locked','-p','carrick-machine','--test','loader']
C='$crate::for_record::'
M=[
 ('no-read-back(union)',B,"            let _ = ($(all.$field,)*);\n","            let _ = all;\n",doc),
 ('no-total-size',B,"$crate::for_record::size_of::<$name>() == end,","$crate::for_record::size_of::<$name>() == end || true,",doc),
 ('no-place',B,'assert!(at == *end, "a gap before this field");','let _ = at;',doc),
 ('place-may-be-further',B,'assert!(at == *end,','assert!(at >= *end,',doc),
 ('place-may-be-nearer',B,'assert!(at == *end,','assert!(at <= *end,',doc),
 ('total-may-be-more',B,"size_of::<$name>() == end,","size_of::<$name>() >= end,",doc),
 ('total-may-be-less',B,"size_of::<$name>() == end,","size_of::<$name>() <= end,",doc),
 ('any-type-is-a-field',B,'pub const fn field<T: super::Record>(','pub const fn field<T>(',doc),
 ('assert-from-outside',B,'            $crate::for_record::assert!(','            assert!(',doc),
 ('size_of-from-outside',B,'                $crate::for_record::size_of::<$name>() == end','                ::core::mem::size_of::<$name>() == end',doc),
 ('offset_of-from-outside',B,'$crate::for_record::offset_of!($name, $field)','::core::mem::offset_of!($name, $field)',doc),
 ('struct-type-inferred',B,'let all: $name = $name {','let all = $name {',doc),
 ('debug-from-outside-named',B,"            $crate::for_record::Debug,\n            $crate::for_record::PartialEq,\n            $crate::for_record::Eq\n        )]\n        $see struct $name {","            Debug,\n            $crate::for_record::PartialEq,\n            $crate::for_record::Eq\n        )]\n        $see struct $name {",doc),
 ('debug-from-outside-newtype',B,"            $crate::for_record::Debug,\n            $crate::for_record::PartialEq,\n            $crate::for_record::Eq,\n            $crate::for_record::PartialOrd","            Debug,\n            $crate::for_record::PartialEq,\n            $crate::for_record::Eq,\n            $crate::for_record::PartialOrd",doc),
 ('no-repr-C',B,"        #[repr(C)]\n        #[$crate","        #[$crate",['cargo','test','--locked','-p','carrick-wire','-p','carrick-elf','--no-fail-fast']),
 ('newtype-not-transparent',B,"        #[repr(transparent)]\n        #[$crate","        #[$crate",['cargo','test','--locked','-p','carrick-wire','-p','carrick-elf','--no-fail-fast']),
 ('note-in-first-segment-only',L,"        let note = notes\n            .filter_map","        let note = notes.take(1)\n            .filter_map",load),
 ('note-in-last-segment-only',L,"        let note = notes\n            .filter_map","        let note = notes.last().into_iter()\n            .filter_map",load),
 ('note-in-first-two-segments',L,"        let note = notes\n            .filter_map","        let note = notes.take(2)\n            .filter_map",load),
 ('note-not-first-in-its-segment',L,'            .flatten()\n            .find(','            .filter_map(|mut n| n.next())\n            .find(',load),
 ('words-in-pieces',R,"if let Some(word) = self.view::<AtomicU64>(i) {","if let Some(word) = self.view::<AtomicU64>(i).filter(|_| false) {",racy),
 ('write-says-it-didnt-fit',R,"        self.part(at, size_of::<T>())?.copy_from(bytes_of(record));\n        Some(())","        self.part(at, size_of::<T>())?.copy_from(bytes_of(record));\n        None",['timeout','60','cargo','test','--locked','-p','carrick-wire','--test','racy','--','a_header']),
]
only=sys.argv[1:]
for name,path,a,b,cmd in M:
    if only and name not in only: continue
    p=os.path.join(ROOT,path); keep=open(p).read()
    if keep.count(a)!=1: print('BAD PATTERN',name,keep.count(a)); continue
    try:
        open(p,'w').write(keep.replace(a,b))
        r=subprocess.run(cmd,cwd=ROOT,capture_output=True,text=True,env={**os.environ,'RUSTC_BOOTSTRAP':'1'})
    finally: open(p,'w').write(keep)
    out=r.stdout+r.stderr; open(f'/tmp/r-mut-{name}.txt','w').write(out)
    failed=[l[:150] for l in out.splitlines() if l.startswith('test ') and 'FAILED' in l and 'result' not in l]
    errs=[l[:150] for l in out.splitlines() if l.startswith('error')]
    print(('CAUGHT ' if failed else 'exit %d '%r.returncode)+name, failed[:4] or errs[:3],flush=True)

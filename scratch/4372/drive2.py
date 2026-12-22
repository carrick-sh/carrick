#!/usr/bin/env python3
"""Interleaved live runs of exec_witness rows on several carrick builds.
drive2.py TAG JOBS ROUNDS ELF 'FORM CASE[,FORM CASE...]' label=cli [label=cli ...]
A root round passes the race delay index (round mod 16), a child round 16."""
import collections, io, json, os, queue, select, subprocess, sys, tarfile, tempfile, threading, time
tag, jobs, rounds, elf, rows = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], [a.split() for a in sys.argv[5].split(',')]
sides = [s.split('=', 1) for s in sys.argv[6:]]
KILL = '/var/lib/carrick-conductor/repo/scripts/sudo/kill.sh'
base = tempfile.mkdtemp(prefix='live-', dir='/var/tmp/4372')
def tar(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode='w') as t:
        for n, d in files:
            i = tarfile.TarInfo(n); i.size = len(d); i.mode = 0o755; t.addfile(i, io.BytesIO(d))
    return b.getvalue()
open(base + '/image.tar', 'wb').write(tar([
    ('manifest.json', b'[{"Config":"config.json","RepoTags":["x86-kvm-hello:latest"],"Layers":["layer.tar"]}]'),
    ('config.json', b'{"architecture":"amd64","os":"linux","config":{"Cmd":["/hello"]}}'),
    ('layer.tar', tar([('.keep', b'')]))]))
env0 = {k: v for k, v in os.environ.items() if not k.startswith('CARRICK_')}
env0['CARRICK_ALLOW_LOAD'] = '1'
work = queue.Queue()
for r in range(1, rounds + 1):
    order = sides if r % 2 else sides[::-1]
    for row in rows:
        for label, cli in order: work.put((r, row, label, cli))
out, lock = [], threading.Lock()
def one(r, row, label, cli, home):
    form, case = row
    args = [form, case, str((r - 1) % 16 if form == 'root' else 16)]
    rid = f'{tag}-{form}-{case}-{label}-{r}'
    env = dict(env0, CARRICK_HOME=home, CARRICK_RUN_ID=rid)
    p = subprocess.Popen([cli, 'run', '--platform', 'linux/amd64', '--pull', 'never', '--volume', f'{elf}:/hello:ro', 'x86-kvm-hello:latest', '/hello', *args],
        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    buf, err, last, hung = b'', b'', time.time(), False
    t0 = last
    fds = {p.stdout.fileno(): 'o', p.stderr.fileno(): 'e'}
    while fds:
        ready, _, _ = select.select(list(fds), [], [], 0.5)
        for fd in ready:
            d = os.read(fd, 65536)
            if not d: del fds[fd]; continue
            if fds[fd] == 'o': buf += d
            else: err += d
            last = time.time()
        if time.time() - last > 6:
            hung = True
            subprocess.run([KILL, rid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            break
    try: code = p.wait(10)
    except subprocess.TimeoutExpired: p.kill(); code = p.wait()
    text = buf.decode('latin1')
    line = f'S {case}\n'
    if hung: kind = 'hang'
    elif form == 'root' and code == 42 and text == line: kind = 'ok42'
    elif form == 'root' and code == 137 and text in ('', line): kind = 'ok137'
    elif form != 'root' and code == 42 and f'P {case} rounds=16 ok\n' in text: kind = 'ok42'
    else: kind = f'exit{code}'
    return dict(run=rid, side=label, row=form + ' ' + case, kind=kind, code=code, tail=text[-60:], err=err[-300:].decode('utf8', 'replace'), secs=round(time.time() - t0, 2))
def worker(i):
    homes = {}
    while True:
        try: r, row, label, cli = work.get_nowait()
        except queue.Empty: return
        if label not in homes:
            homes[label] = f'{base}/home-{i}-{label}'
            subprocess.run([cli, 'load', '--input', base + '/image.tar'], env=dict(env0, CARRICK_HOME=homes[label]), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        res = one(r, row, label, cli, homes[label])
        with lock:
            out.append(res)
            with open(f'/var/tmp/4372/live-{tag}.jsonl', 'a') as f: f.write(json.dumps(res) + '\n')
t0 = time.time()
ts = [threading.Thread(target=worker, args=(i,)) for i in range(jobs)]
[t.start() for t in ts]; [t.join() for t in ts]
for row in rows:
    name = ' '.join(row)
    for label, _ in sides:
        rs = [x for x in out if x['side'] == label and x['row'] == name]
        print(name, label, len(rs), dict(collections.Counter(x['kind'] for x in rs)), 'mean s', round(sum(x['secs'] for x in rs) / max(1, len(rs)), 2))
for x in out:
    if not x['kind'].startswith('ok') and x['kind'] != 'hang': print(x['run'], x['kind'], repr(x['tail']), x['err'][-160:].strip())
print('hung:', ' '.join(x['run'] for x in out if x['kind'] == 'hang'))
print('wall', round(time.time() - t0, 1))

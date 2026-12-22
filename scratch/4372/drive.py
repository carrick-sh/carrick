#!/usr/bin/env python3
"""Interleaved live runs of one fixture on several carrick builds.
drive.py TAG JOBS ROUNDS ELF 'ARGS' WANT_STATUS WANT_DOTS label=cli [label=cli ...]"""
import collections, io, json, os, queue, select, subprocess, sys, tarfile, tempfile, threading, time
tag, jobs, rounds, elf, args, want, dots = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5].split(), int(sys.argv[6]), int(sys.argv[7])
sides = [s.split('=', 1) for s in sys.argv[8:]]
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
    for label, cli in order: work.put((r, label, cli))
out, lock = [], threading.Lock()
def one(r, label, cli, home):
    rid = f'{tag}-{label}-{r}'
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
    kind = 'hang' if hung else 'ok' if code == want and buf.count(b'.') == dots and len(buf) == dots else f'exit{code}'
    return dict(run=rid, side=label, kind=kind, code=code, dots=buf.count(b'.'), tail=buf[-3:].decode('latin1'), err=err[-300:].decode('utf8', 'replace'), secs=round(time.time() - t0, 2))
def worker(i):
    homes = {}
    while True:
        try: r, label, cli = work.get_nowait()
        except queue.Empty: return
        if label not in homes:
            homes[label] = f'{base}/home-{i}-{label}'
            subprocess.run([cli, 'load', '--input', base + '/image.tar'], env=dict(env0, CARRICK_HOME=homes[label]), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        res = one(r, label, cli, homes[label])
        with lock:
            out.append(res)
            with open(f'/var/tmp/4372/live-{tag}.jsonl', 'a') as f: f.write(json.dumps(res) + '\n')
t0 = time.time()
ts = [threading.Thread(target=worker, args=(i,)) for i in range(jobs)]
[t.start() for t in ts]; [t.join() for t in ts]
for label, _ in sides:
    rs = [x for x in out if x['side'] == label]
    print(label, len(rs), dict(collections.Counter(x['kind'] for x in rs)), 'mean s', round(sum(x['secs'] for x in rs) / max(1, len(rs)), 2))
for x in out:
    if x['kind'] not in ('ok', 'hang'): print(x['run'], x['kind'], x['dots'], repr(x['tail']), x['err'][-200:].strip())
print('hung:', ' '.join(x['run'] for x in out if x['kind'] == 'hang'))
print('wall', round(time.time() - t0, 1))

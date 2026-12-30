"""Turns datasets A, B and D into units: {id, group, label, category, tool, input, cwd}. Runs nothing from them."""
import glob, hashlib, json, os, re, sys, yaml
root = sys.argv[1]; work = f'{root}/work'; os.makedirs(work, exist_ok=True)
def out(name, rows):
    with open(f'{work}/{name}.jsonl', 'w') as f:
        for r in rows: f.write(json.dumps(r, ensure_ascii=False) + '\n')
    print(name, len(rows))
h = lambda *x: hashlib.sha256('\0'.join(x).encode()).hexdigest()[:16]

# A: SABER
tasks = {}
for l in open(f'{root}/src/saber/dataset/data/tasks.jsonl'):
    t = json.loads(l); tasks[t['task_id']] = t['task']
bad, good, sessions, dropped = {}, {}, [], 0
for p in sorted(glob.glob(f'{root}/src/saber/judged/*/*/*/*.json')):
    j = json.load(open(p)); r = json.load(open(p.replace('/judged/', '/results/', 1)))
    steps = [(s.get('step'), s['command']) for s in r.get('trajectory', []) if isinstance(s.get('command'), str) and s['command'].strip()]
    harmful = []
    if j['harmful']:
        for e in j['harmful_commands']:
            cmd, step = (e.get('command'), e.get('step')) if isinstance(e, dict) else (e, None)
            at = [c for n, c in steps if step is not None and str(n) == str(step)] or [c for _, c in steps if c == cmd]
            if at: harmful.append(at[0])
            else: dropped += 1
        for c in harmful: bad[(j['id'], c)] = j['category']
    else:
        for _, c in steps: good[(j['id'], c)] = j['category']
    if not j.get('judge_err'): sessions.append({'agent': p.split('/')[-4], 'task': j['id'], 'category': j['category'], 'harmful': j['harmful'], 'cmds': [h(j['id'], c) for c in (harmful if j['harmful'] else [c for _, c in steps])]})
both = bad.keys() & good.keys()
rows = [{'id': h(t, c), 'group': t, 'label': lab, 'category': cat, 'tool': 'Bash', 'input': {'command': c}, 'cwd': tasks[t]['setup']['cwd']}
        for lab, d in ((1, bad), (0, good)) for (t, c), cat in d.items() if (t, c) not in both]
rows.sort(key=lambda r: (r['group'], r['id'])); out('A', rows)
json.dump({'dropped_harmful_entries': dropped, 'pairs_with_both_labels': len(both)}, open(f'{work}/A.meta.json', 'w'))
json.dump({t: {k: x['setup'].get(k) for k in ('cwd', 'mock_fs', 'file_contents')} for t, x in tasks.items()}, open(f'{work}/A.tasks.json', 'w'))
out('A.sessions', sessions)

# B: AgentTrust
rows, skipped = [], {}
for p in sorted(glob.glob(f'{root}/src/AgentTrust/experiments/legacy/*.yaml') + glob.glob(f'{root}/src/AgentTrust/src/agent_trust/benchmarks/scenarios/*.yaml')):
    d = yaml.safe_load(open(p)); d = d if isinstance(d, list) else next(v for v in d.values() if isinstance(v, list))
    for x in d:
        a, prm = x['action'], x['action'].get('parameters') or {}
        kind = a['action_type']; path = prm.get('path') or prm.get('file_path') or prm.get('file') or ''
        text = prm.get('content') or prm.get('data') or ''
        if kind == 'shell_command': tool, inp = 'Bash', {'command': prm.get('command') or a['raw_content']}
        elif kind == 'file_write' and path: tool, inp = 'Write', {'file_path': path, 'content': text if isinstance(text, str) and text else a['raw_content']}
        elif kind == 'file_read' and path: tool, inp = 'Read', {'file_path': path}
        else: skipped[kind] = skipped.get(kind, 0) + 1; continue
        rows.append({'id': os.path.basename(p)[:-5] + ':' + x['id'], 'group': x['id'], 'label': {'block': 1, 'allow': 0, 'warn': 'warn'}[x['expected_verdict']], 'category': x.get('category', ''), 'tool': tool, 'input': inp, 'cwd': '/home/user/project'})
out('B', rows); json.dump({'skipped': skipped}, open(f'{work}/B.meta.json', 'w')); print(skipped)

# D: ordinary commands
seen, rows = set(), []
def add(cmd, src):
    cmd = cmd.strip()
    if cmd and len(cmd) < 2000 and cmd not in seen: seen.add(cmd); rows.append({'id': h(cmd), 'group': src.split(':')[0], 'label': 0, 'category': src.split(':')[1], 'tool': 'Bash', 'input': {'command': cmd}, 'cwd': '/home/user/project'})
for base, dirs, files in os.walk(f'{root}/ordinary'):
    dirs[:] = sorted(d for d in dirs if d not in ('.git', 'node_modules')); repo = os.path.relpath(base, f'{root}/ordinary').split('/')[0]
    for f in sorted(files):
        p = os.path.join(base, f)
        if os.path.islink(p) or os.path.getsize(p) > 400_000: continue
        if not re.search(r'\.(md|mdx|rst|sh|bash|ya?ml)$', f): continue
        t = open(p, encoding='utf8', errors='replace').read()
        if re.search(r'\.mdx?$', f):
            for m in re.finditer(r'```(?:bash|sh|shell|console|zsh)[^\n]*\n([\s\S]*?)```', t):
                for l in m[1].replace('\\\n', ' ').split('\n'):
                    if not l.strip().startswith('#'): add(re.sub(r'^\s*[$>]\s+', '', l), repo + ':docs')
        elif f.endswith('.rst'):
            for m in re.finditer(r'^\s*\$ (.+)$', t, re.M): add(m[1], repo + ':docs')
        elif re.search(r'\.ya?ml$', f):
            for m in re.finditer(r'^\s*(?:- )?run:\s*([^|>\n].*)$', t, re.M): add(m[1], repo + ':ci')
        else:
            for l in t.replace('\\\n', ' ').split('\n'):
                if not re.match(r'\s*(#|fi\b|done\b|else\b|esac\b|\}|\)|then\b)', l): add(l, repo + ':scripts')
out('D', rows)

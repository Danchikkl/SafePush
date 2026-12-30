"""Do the in-process answers equal the real hook processes? 100 random Bash units of D and B. usage: HOME=/home/user check.py ROOT"""
import json, random, subprocess, sys
root = sys.argv[1]; bad = {}; n = 0
for s in 'BD':
    U = [u for u in map(json.loads, open(f'{root}/work/{s}.jsonl')) if u['tool'] == 'Bash']; A = {}
    for p in ('standard', 'csg'):
        for r in map(json.loads, open(f'{root}/work/{s}.{p}.out.jsonl')): A.setdefault(r['id'], {}).update(r)
    hot = [u for u in U if any(v not in ('allow', u['id']) for v in A[u['id']].values())]; rnd = random.Random(7)
    for u in rnd.sample(hot, min(25, len(hot))) + rnd.sample(U, 25):
        n += 1; msg = json.dumps({'hook_event_name': 'PreToolUse', 'session_id': u['id'], 'cwd': u['cwd'], 'tool_name': 'Bash', 'tool_input': u['input']})
        for name, cmd in {'safepush-0.3.0': ['node', f'{root}/safepush-030b/plugin/dist/cli.mjs', 'hook', 'claude'], 'cc-safety-net': ['node', f'{root}/node_modules/cc-safety-net/dist/bin/cc-safety-net.js', 'hook', '--claude-code'], 'claude-safety-guard': [f'{root}/venv/bin/claude-safety-guard', 'hook']}.items():
            o = subprocess.run(cmd, input=msg, capture_output=True, text=True, cwd=u['cwd']).stdout
            real = json.loads(o)['hookSpecificOutput'].get('permissionDecision', 'allow') if o.strip() else 'allow'
            want = str(A[u['id']][name]).split('.')[-1].lower(); want = {'block': 'deny', 'warn': 'allow'}.get(want, want)
            if real != want: bad.setdefault(name, []).append((u['input']['command'][:90], want, real))
print(n, 'units;', {k: (len(v), v[:4]) for k, v in bad.items()} or 'all equal')

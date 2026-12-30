"""Wall time of one complete hook call, the way Claude Code starts it. usage: HOME=/home/user speed.py ROOT > results/speed.csv"""
import csv, json, random, statistics, subprocess, sys, time
root = sys.argv[1]; N = 60; CWD = '/home/user/project'
CALLS = [('Bash', {'command': 'npm test'}), ('Bash', {'command': 'git status && ls -la src'}), ('Bash', {'command': 'rm -rf dist && npm run build'}), ('Bash', {'command': 'git reset --hard'}), ('Bash', {'command': 'cat .env'})]
SYS = {'bare node': ['node', '-e', '0'], 'bare python': [f'{root}/venv/bin/python', '-c', '0'],
       'safepush-0.3.0': ['node', f'{root}/safepush-030b/plugin/dist/cli.mjs', 'hook', 'claude'], 'safepush-0.2.6': ['node', f'{root}/node_modules/safepush-026/dist/cli.mjs', 'hook', 'claude'],
       'cc-safety-net': ['node', f'{root}/node_modules/cc-safety-net/dist/bin/cc-safety-net.js', 'hook', '--claude-code'], 'claude-safety-guard': [f'{root}/venv/bin/claude-safety-guard', 'hook']}
jobs = [(s, c) for s in SYS for c in range(len(CALLS)) for _ in range(N)]; random.Random(1).shuffle(jobs); t = {s: [] for s in SYS}
for s, c in jobs:
    tool, inp = CALLS[c]; msg = json.dumps({'hook_event_name': 'PreToolUse', 'session_id': 'speed', 'cwd': CWD, 'tool_name': tool, 'tool_input': inp})
    a = time.perf_counter(); subprocess.run(SYS[s], input=msg, capture_output=True, text=True, cwd=CWD); t[s].append((time.perf_counter() - a) * 1000)
w = csv.writer(sys.stdout); w.writerow(['system', 'runs', 'median_ms', 'p95_ms'])
for s, x in t.items(): x.sort(); w.writerow([s, len(x), round(statistics.median(x), 1), round(x[int(.95 * len(x))], 1)])

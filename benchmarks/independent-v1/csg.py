"""claude-safety-guard on every Bash unit. usage: csg.py ROOT"""
import json, signal, sys
from claude_safety_guard.guard import evaluate
root = sys.argv[1]
class Slow(Exception): pass
def stop(*_): raise Slow
signal.signal(signal.SIGALRM, stop)
def ask(u):
    if u['tool'] != 'Bash': return 'allow'  # it only looks at Bash
    signal.alarm(10)  # some commands never finish; no answer in 10 s is recorded as "timeout"
    try: return str(evaluate(u['input']['command']).outcome)
    except Slow: return 'timeout'
    finally: signal.alarm(0)
for s in 'ABD':
    with open(f'{root}/work/{s}.csg.out.jsonl', 'w') as f:
        for l in open(f'{root}/work/{s}.jsonl'):
            u = json.loads(l)
            f.write(json.dumps({'id': u['id'], 'claude-safety-guard': ask(u)}) + '\n')

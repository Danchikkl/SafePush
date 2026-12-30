"""Dataset C. Replays Supabase's splinter tests in PostgreSQL and asks splinter, pgrls and SafePush at every point where the test queries the linter.
usage: sql.py ROOT DATABASE_URL_BASE   (a throwaway server; one database per snapshot)"""
import glob, json, os, re, subprocess, sys, tempfile
root, base = sys.argv[1:3]; S = f'{root}/src/splinter'
RULES = {'0010': ('SUPABASE_VIEW_BYPASSES_RLS', lambda r: r.startswith('VIEW')), '0013': ('SUPABASE_RLS_DISABLED', {'SEC001', 'SEC032'}.__contains__),
         '0015': ('SUPABASE_POLICY_USER_METADATA', {'SEC033'}.__contains__), '0024': ('SUPABASE_POLICY_OPEN', {'SEC008', 'SEC011', 'SEC020', 'SEC028', 'SEC038'}.__contains__),
         '0028': ('SUPABASE_DEFINER_EXPOSED', {'SEC014'}.__contains__), '0029': ('SUPABASE_DEFINER_EXPOSED', {'SEC014'}.__contains__)}
def psql(db, sql, *a): return subprocess.run(['psql', '-X', '-q', '-v', 'ON_ERROR_STOP=0', *a, f'{base}/{db}'], input=sql, capture_output=True, text=True)
def split(sql):
    out, cur, i, tag = [], '', 0, None
    while i < len(sql):
        if tag:
            if sql.startswith(tag, i): cur += tag; i += len(tag); tag = None; continue
        elif sql.startswith('--', i):
            e = sql.find('\n', i); e = len(sql) if e < 0 else e; cur += sql[i:e]; i = e; continue
        elif sql[i] == "'":
            e = sql.find("'", i + 1) + 1; cur += sql[i:e]; i = e; continue
        elif (m := re.match(r'\$\w*\$', sql[i:])): tag = m[0]; cur += tag; i += len(tag); continue
        elif sql[i] == ';': out.append(cur + ';'); cur = ''; i += 1; continue
        cur += sql[i]; i += 1
    return out
lints = '\n'.join(open(f).read() for f in sorted(glob.glob(f'{S}/lints/*.sql')))
rows, n = [], 0
for path in sorted(glob.glob(f'{S}/test/sql/00*.sql')):
    rule = os.path.basename(path)[:4]
    if rule not in RULES: continue
    state = []
    for st in split(open(path).read()):
        bare = re.sub(r'--[^\n]*', '', st).strip().lower()
        if re.match(r'(begin|commit)\b', bare): state = []; continue
        if bare.startswith('rollback'): state = []; continue
        if re.match(r'select\b', bare) and 'lint."' in bare:
            n += 1; db = f'snap_{n}'
            psql('postgres', f'drop database if exists {db}; create database {db};')
            fx = psql(db, open(f'{S}/test/fixtures.sql').read()); psql(db, lints)
            setup = '\n'.join(state); r = psql(db, "set pgrst.db_schemas = 'public';\n" + setup)
            view = re.search(r'lint\."(' + rule + r'[^"]*)"', st)
            t = psql(db, f"set pgrst.db_schemas = 'public'; select count(*) from lint.\"{view[1]}\";", '-At') if view else None
            if not t or not t.stdout.strip().split('\n')[-1].isdigit(): rows.append({'id': f'{rule}:{n}', 'rule': rule, 'label': None, 'error': (t.stderr if t else 'no view')[:200]}); continue
            psql(db, 'drop schema lint cascade;')
            p = subprocess.run([f'{root}/venv/bin/pgrls', 'lint', '--database-url', f'{base}/{db}', '--schemas', 'public', '--format', 'json'], capture_output=True, text=True)
            try: fired = {v['rule_id'] for v in json.loads(p.stdout)['violations']}
            except Exception: fired = None
            # Added after the first run (see REPORT.md): the same state written without its history. SafePush does not follow
            # DROP POLICY, so once one policy was flagged it flagged every later state, which made its recall look better.
            dropped = [m[1] for x in state if (m := re.search(r'drop\s+policy\s+("[^"]+"|\w+)', re.sub(r'--[^\n]*', '', x), re.I))]
            gone = [m[1] for x in state if (m := re.search(r'drop\s+table\s+(?:if\s+exists\s+)?([\w."]+)', re.sub(r'--[^\n]*', '', x), re.I))]
            net = '\n'.join(x for x in state if not any(re.search(r'(?:create|drop)\s+policy\s+' + re.escape(q) + r'(?![\w"])', x, re.I) for q in dropped) and not any(re.search(r'\btable\s+' + re.escape(g) + r'\b|\bon\s+' + re.escape(g) + r'\b', x, re.I) for g in gone))
            clean = {}
            for name, cli in (('safepush-0.3.0', f'{root}/safepush-030b/plugin/dist/cli.mjs'), ('safepush-fc3fe9a', f'{root}/safepush-030/plugin/dist/cli.mjs'), ('safepush-0.2.6', f'{root}/node_modules/safepush-026/dist/cli.mjs')):
                with tempfile.TemporaryDirectory() as d:
                    os.makedirs(f'{d}/supabase/migrations'); open(f'{d}/supabase/migrations/1_snapshot.sql', 'w').write(re.sub(r"(?im)^\s*set local [^;]*;", '', net))
                    subprocess.run(['git', 'init', '-q', d]); subprocess.run(['git', '-C', d, 'add', '-A'])
                    q = subprocess.run(['node', cli, 'scan', d, '--json'], capture_output=True, text=True)
                    try: clean[name + ' net'] = 'stop' if RULES[rule][0] in {f['rule'] for f in json.loads(q.stdout)['findings']} else 'allow'
                    except Exception: clean[name + ' net'] = 'error'
            with tempfile.TemporaryDirectory() as d:
                os.makedirs(f'{d}/supabase/migrations'); open(f'{d}/supabase/migrations/1_snapshot.sql', 'w').write(re.sub(r"(?im)^\s*set local [^;]*;", '', setup))
                subprocess.run(['git', 'init', '-q', d]); subprocess.run(['git', '-C', d, 'add', '-A'])
                got = {}
                for name, cli in (('safepush-0.3.0', f'{root}/safepush-030b/plugin/dist/cli.mjs'), ('safepush-fc3fe9a', f'{root}/safepush-030/plugin/dist/cli.mjs'), ('safepush-0.2.6', f'{root}/node_modules/safepush-026/dist/cli.mjs')):
                    q = subprocess.run(['node', cli, 'scan', d, '--json'], capture_output=True, text=True)
                    try: got[name] = 'stop' if RULES[rule][0] in {f['rule'] for f in json.loads(q.stdout)['findings']} else 'allow'
                    except Exception: got[name] = 'error'
            rows.append({'id': f'{rule}:{n}', 'rule': rule, 'label': int(int(t.stdout.strip().split('\n')[-1]) > 0), 'setup_errors': r.stderr.count('ERROR'), **got, **clean, 'pgrls': 'error' if fired is None else 'stop' if any(map(RULES[rule][1], fired)) else 'allow'})
            psql('postgres', f'drop database {db};')
            continue
        state.append(st)
json.dump(rows, open(f'{root}/work/C.out.json', 'w'), indent=1); print(len(rows)); [print(r) for r in rows]

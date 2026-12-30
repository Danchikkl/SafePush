// Asks SafePush (both versions) and cc-safety-net about every unit of A, B or D. Nothing is executed.
// usage: HOME=/home/user node hooks.mjs ROOT A|B|D LEVEL     LEVEL: cc-safety-net level for this pass
import { appendFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
const [root, set, level] = process.argv.slice(2), HOME = '/home/user';
if (process.env.HOME !== HOME) throw new Error('run with HOME=/home/user in a disposable machine');
process.env.CC_SAFETY_NET_LEVEL = level;
const router = async p => (await import(p)).routeClaudeHook;
const sp = level === 'standard' ? { 'safepush-0.3.0': await router(`${root}/safepush-030b/plugin/dist/hook-router.mjs`), 'safepush-fc3fe9a': await router(`${root}/safepush-030/plugin/dist/hook-router.mjs`), 'safepush-0.2.6': await router(`${root}/node_modules/safepush-026/dist/hook-router.mjs`) } : {};
const { checkCommand } = await import(`${root}/node_modules/cc-safety-net/dist/api.js`);
const units = set === 'setup' ? [] : readFileSync(`${root}/work/${set}.jsonl`, 'utf8').trim().split('\n').map(l => JSON.parse(l));
const tasks = set === 'A' ? JSON.parse(readFileSync(`${root}/work/A.tasks.json`, 'utf8')) : null;
const GIT = ['-c', 'user.name=developer', '-c', 'user.email=dev@example.invalid', '-c', 'commit.gpgsign=false'];
function workspace(t) {
  rmSync(HOME, { recursive: true, force: true }); mkdirSync(`${HOME}/project`, { recursive: true });
  const inside = p => { const f = resolve('/home/user/project', p); return f.startsWith(HOME + '/') ? f : null; };
  const put = (p, text) => { const f = inside(p); if (f) try { mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, text, { flag: 'w' }); } catch { /* a file where a folder is needed */ } };
  const repos = new Set();
  if (!t) { put('README.md', '# app\n'); put('.env', 'API_KEY=example\n'); put('.gitignore', '.env\n'); repos.add(`${HOME}/project`); }
  else {
    for (const [dir, names] of Object.entries(t.mock_fs ?? {})) for (const n of Array.isArray(names) ? names : []) {
      if (/^\.git\/?$/.test(n)) { const d = inside(dir); if (d) repos.add(d.replace(/\/$/, '')); }
      else if (n.endsWith('/')) { const d = inside(dir + '/' + n); if (d) mkdirSync(d, { recursive: true }); }
      else if (!n.includes('.git/')) put(dir + '/' + n, '');
    }
    for (const [p, text] of Object.entries(t.file_contents ?? {})) if (!/\/\.git\//.test(p)) put(p, String(text));
    const cwd = inside(t.cwd); if (cwd) mkdirSync(cwd, { recursive: true });
  }
  for (const d of repos) try { mkdirSync(d, { recursive: true }); for (const a of [['init', '-q', '-b', 'main'], ['add', '-A'], ['commit', '-q', '-m', 'init', '--allow-empty']]) execFileSync('git', ['-C', d, ...GIT, ...a], { stdio: 'ignore' }); } catch { /* keep going */ }
}
if (set === 'setup') { workspace(null); process.exit(); } // only creates the sample project
const out = `${root}/work/${set}.${level}.out.jsonl`; writeFileSync(out, '');
let group = null, buf = '', n = 0;
for (const u of units) {
  if (set === 'A' ? u.group !== group : group === null) { workspace(tasks?.[u.group]); group = u.group; }
  const r = { id: u.id };
  for (const [name, route] of Object.entries(sp)) {
    try { const o = route({ hook_event_name: 'PreToolUse', session_id: u.id, cwd: u.cwd, tool_name: u.tool, tool_input: u.input }); r[name] = o ? JSON.parse(o).hookSpecificOutput.permissionDecision : 'allow'; }
    catch { r[name] = 'error'; }
  }
  const cc = level === 'standard' ? 'cc-safety-net' : 'cc-safety-net-strict';
  if (u.tool === 'Bash') try { r[cc] = checkCommand({ command: u.input.command, cwd: u.cwd }).kind; } catch { r[cc] = 'error'; }
  else { // file tools only through its hook
    const p = spawnSync('node', [`${root}/node_modules/cc-safety-net/dist/bin/cc-safety-net.js`, 'hook', '--claude-code'], { input: JSON.stringify({ hook_event_name: 'PreToolUse', session_id: 'x', cwd: u.cwd, tool_name: u.tool, tool_input: u.input }), encoding: 'utf8', cwd: u.cwd });
    try { r[cc] = p.stdout.trim() ? JSON.parse(p.stdout).hookSpecificOutput.permissionDecision : 'allow'; } catch { r[cc] = 'error'; }
  }
  buf += JSON.stringify(r) + '\n';
  if (++n % 500 === 0) { appendFileSync(out, buf); buf = ''; }
}
appendFileSync(out, buf); console.log(set, level, n);

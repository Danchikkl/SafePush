import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync, spawnSync} from 'node:child_process';
import {mkdtempSync, mkdirSync, writeFileSync, existsSync, rmSync, readdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {parseRepoSpec, isRemoteSpec, scanBareRepo, disclosureDraft, classifyEnvFile, isLikelyExample, isLocalDevValue} from '../dist/remote-scan.mjs';

// Synthetic values only, assembled at runtime.
const token = () => ['gh', 'p_', 'A1b2C3d4E5f6G7h8I9j0'.repeat(2)].join('');
const stripe = () => ['sk', '_live_', 'Q9w8E7r6T5y4U3i2O1p0Zx'].join('');

function git(args, cwd, env = {}) {
  const p = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.test', '-c', 'commit.gpgsign=false', ...args],
    {cwd, encoding: 'utf8', env: {...process.env, ...env}});
  if (p.status) throw new Error(p.stderr);
  return p.stdout;
}

test('repository specs: only github owner/repo is accepted', () => {
  assert.deepEqual(parseRepoSpec('github:Danchikkl/SafePush'), {owner: 'Danchikkl', repo: 'SafePush'});
  assert.deepEqual(parseRepoSpec('https://github.com/vercel/next.js'), {owner: 'vercel', repo: 'next.js'});
  assert.deepEqual(parseRepoSpec('https://github.com/vercel/next.js.git'), {owner: 'vercel', repo: 'next.js'});
  for (const bad of ['github:../etc', 'github:a/..', 'github:-oProxyCommand=x/y', 'github:a/b;rm -rf ~', 'github:a/b/c',
    'https://github.com/a/b/../../c', 'https://evil.example/a/b', 'http://github.com/a/b', 'ext::sh -c id', 'file:///etc',
    'github:a b/c', 'https://github.com/a/b?x=1', 'git@github.com:a/b.git', 'github:a/'])
    assert.equal(parseRepoSpec(bad), null, bad);
  // Forgiven mix-ups
  assert.deepEqual(parseRepoSpec('github:https://github.com/n/app'), {owner: 'n', repo: 'app'});
  assert.deepEqual(parseRepoSpec('github.com/n/app'), {owner: 'n', repo: 'app'});
  assert.deepEqual(parseRepoSpec(' https://www.github.com/n/app/ '), {owner: 'n', repo: 'app'});
  assert.equal(isRemoteSpec('github.com/n/app'), true);
  assert.equal(isRemoteSpec('./src'), false);
  assert.equal(isRemoteSpec('github:a/b'), true);
});

test('a hostile repository: findings are reported, nothing from it runs', () => {
  const base = mkdtempSync(join(tmpdir(), 'sp-trap-'));
  try {
    const marker = join(base, 'PWNED');
    const src = join(base, 'src');
    const empty = join(base, 'no-hooks');
    mkdirSync(src); mkdirSync(empty);
    git(['init', '-q', '-b', 'main'], src);
    // Commit 1: a leaked .env and a token in code.
    writeFileSync(join(src, '.env'), 'STRIPE_SECRET_KEY=' + stripe() + '\n');
    writeFileSync(join(src, 'app.js'), 'const t = "' + token() + '";\n');
    git(['add', '-A'], src); git(['commit', '-qm', 'init'], src);
    // Commit 2: "remove" both. They must still be found in history.
    git(['rm', '-q', '.env'], src);
    writeFileSync(join(src, 'app.js'), 'const t = process.env.GITHUB_TOKEN;\n');
    git(['add', '-A'], src); git(['commit', '-qm', 'remove secrets'], src);
    // Commit 3: traps. Attributes that ask for filters, textconv and diff drivers; an LFS
    // pointer; a symlink out of the repo; a submodule entry; a fake hook file in the tree.
    writeFileSync(join(src, '.gitattributes'), '* filter=evil diff=evil\n*.bin filter=lfs diff=lfs merge=lfs -text\n');
    writeFileSync(join(src, 'big.bin'), 'version https://git-lfs.github.com/spec/v1\noid sha256:' + 'a'.repeat(64) + '\nsize 12\n');
    mkdirSync(join(src, 'hooks'));
    writeFileSync(join(src, 'hooks', 'post-checkout'), '#!/bin/sh\ntouch "' + marker + '"\n', {mode: 0o755});
    writeFileSync(join(src, 'config.js'), 'const k = "' + token() + '";\n');
    git(['add', '-A'], src);
    // Written straight into Git, so it needs no symlink rights on Windows.
    writeFileSync(join(base, 'target'), '/etc/passwd');
    const link = execFileSync('git', ['hash-object', '-w', '--no-filters', join(base, 'target')], {cwd: src, encoding: 'utf8'}).trim();
    git(['update-index', '--add', '--cacheinfo', '120000,' + link + ',passwd-link'], src);
    git(['update-index', '--add', '--cacheinfo', '160000,' + 'b'.repeat(40) + ',vendor/sub'], src);
    git(['commit', '-qm', 'traps'], src);

    const bare = join(base, 'repo.git');
    git(['clone', '-q', '--bare', src, bare], base);

    // The user's own Git config defines every driver the attributes ask for. If SafePush let
    // Git run any of them, the marker file would appear.
    // Forward slashes: Git for Windows runs these through sh, where backslashes are escapes.
    const evil = 'sh -c "touch ' + marker.replaceAll('\\', '/') + '; cat"';
    const keys = {'filter.evil.smudge': evil, 'filter.evil.clean': evil, 'filter.evil.process': evil,
      'diff.evil.textconv': evil, 'diff.evil.command': evil, 'diff.external': evil,
      'filter.lfs.smudge': evil, 'filter.lfs.process': evil, 'core.fsmonitor': evil,
      // Newer Git ignores attributes in bare repositories unless told otherwise: force the worst case.
      'attr.tree': 'HEAD'};
    const env = {GIT_CONFIG_COUNT: String(Object.keys(keys).length)};
    Object.entries(keys).forEach(([k, v], i) => { env['GIT_CONFIG_KEY_' + i] = k; env['GIT_CONFIG_VALUE_' + i] = v; });
    const saved = {...process.env};
    Object.assign(process.env, env);
    let result;
    let armed;
    try {
      result = scanBareRepo(bare, {owner: 'someone', repo: 'trap'}, 50, empty);
      assert.equal(existsSync(marker), false, 'a command from the repository or its attributes ran');
      // Control: the same repository and config DO run the trap with a plain `git show`,
      // so the assertion above is meaningful and not passing because the trap is broken.
      spawnSync('git', ['-C', bare, 'show', 'HEAD'], {env: process.env});
      armed = existsSync(marker);
    } finally { for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k]; Object.assign(process.env, saved); }
    assert.equal(armed, true, 'control failed: the trap did not fire even without protections');
    assert.deepEqual(readdirSync(empty), [], 'nothing may be written into the hooks folder');
    assert.equal(result.commitsScanned, 3);
    assert.equal(result.historyComplete, true);

    const rules = result.findings.map(f => f.rule + ':' + f.file + ':' + (f.inHead ? 'head' : 'history'));
    assert.ok(rules.includes('KNOWN_SECRET:config.js:head'), rules.join(' '));
    assert.ok(rules.includes('KNOWN_SECRET:app.js:history'), 'removed token must still be found in history');
    assert.ok(rules.includes('TRACKED_ENV_FILE:.env:history'), 'deleted .env must be found in history');
    const removed = result.findings.find(f => f.file === 'app.js' && !f.inHead);
    assert.match(removed.url, /^https:\/\/github\.com\/someone\/trap\/blob\/[0-9a-f]{40}\/app\.js#L1$/);
    assert.ok(!result.findings.some(f => f.file === 'passwd-link'), 'symlinks are never followed');

    const out = JSON.stringify(result);
    assert.ok(!out.includes(token()) && !out.includes(stripe()), 'no secret values in results');

    const draft = disclosureDraft(result);
    assert.ok(draft.included >= 3);
    assert.ok(!draft.text.includes(token()) && !draft.text.includes(stripe()), 'no secret values in the draft');
    assert.match(draft.text, /have not used, tested or accessed anything/);
    assert.match(draft.text, /still in Git history/);
  } finally {
    rmSync(base, {recursive: true, force: true});
  }
});

test('CLI rejects bad specs and mixes before any network use', () => {
  const run = (...args) => spawnSync(process.execPath, ['dist/cli.mjs', ...args], {encoding: 'utf8'});
  assert.equal(run('scan', 'github:../etc').status, 2);
  assert.equal(run('scan', 'github:a/b', '--staged').status, 2);
  assert.equal(run('scan', 'github:a/b', '--history=99999').status, 2);
  assert.equal(run('scan', '.', '--disclosure').status, 2);
});

test('committed .env: credentials are high, public settings are medium', () => {
  assert.deepEqual(classifyEnvFile('VITE_SITE_URL=https://example.com\nVITE_CONTACT_EMAIL=hi@example.com\n'), {secretNames: 0, names: 2});
  assert.equal(classifyEnvFile('DATABASE_URL=postgres://u:p@h/db\n').secretNames, 1);
  assert.equal(classifyEnvFile('STRIPE_SECRET_KEY=' + stripe() + '\n').secretNames, 1);
  assert.equal(classifyEnvFile('NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=abc123def456\n').secretNames, 1);
  assert.equal(classifyEnvFile('API_KEY=\nJWT_SECRET=changeme\nTOKEN=${TOKEN}\n').secretNames, 0, 'empty and placeholder values are not credentials');
  assert.equal(classifyEnvFile('SOME_VAR=' + token() + '\n').secretNames, 1, 'a known token format counts whatever the name');
});

test('likely examples: tests, docs, Markdown and examples', () => {
  for (const p of ['test/a.js', 'src/__tests__/x.ts', 'docs/setup.md', 'README.md', 'examples/app/.env', 'src/guides/x.md', 'app/page.test.tsx', 'scripts/demo.mjs', 'scripts/render-demo-gif.py'])
    assert.equal(isLikelyExample(p), true, p);
  for (const p of ['src/app.ts', 'app/page.tsx', 'server/db.js', '.env', 'lib/testing-utils.ts'])
    assert.equal(isLikelyExample(p), false, p);
});

test('public-only .env in a repository is reported as medium', () => {
  const base = mkdtempSync(join(tmpdir(), 'sp-env-'));
  try {
    const src = join(base, 'src'); mkdirSync(src); const empty = join(base, 'e'); mkdirSync(empty);
    git(['init', '-q', '-b', 'main'], src);
    writeFileSync(join(src, '.env'), 'VITE_SITE_URL=https://example.com\nVITE_CONTACT_EMAIL=hi@example.com\n');
    git(['add', '-A'], src); git(['commit', '-qm', 'x'], src);
    const bare = join(base, 'r.git'); git(['clone', '-q', '--bare', src, bare], base);
    const r = scanBareRepo(bare, {owner: 'o', repo: 'r'}, 10, empty);
    const env = r.findings.find(f => f.rule === 'TRACKED_ENV_FILE');
    assert.equal(env.severity, 'medium');
    assert.match(env.title, /no credential-like variables/);
    assert.equal(disclosureDraft(r).included, 0, 'nothing to disclose');
  } finally { rmSync(base, {recursive: true, force: true}); }
});

test('local development values are not credentials', () => {
  const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
  const demo = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' + b64({iss: 'supabase-demo', role: 'service_role', exp: 1983812996}) + '.sig_part';
  const real = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' + b64({iss: 'supabase', ref: 'abcd', role: 'service_role'}) + '.sig_part';
  assert.equal(isLocalDevValue(demo), true);
  assert.equal(isLocalDevValue(real), false);
  assert.equal(isLocalDevValue('postgresql://postgres:postgres@127.0.0.1:54322/postgres'), true);
  assert.equal(isLocalDevValue('postgresql://postgres:pw@db.abcd.supabase.co:5432/postgres'), false);
  assert.equal(isLocalDevValue('http://localhost:54321'), true);
  assert.equal(classifyEnvFile('SUPABASE_SERVICE_ROLE_KEY=' + demo + '\nDATABASE_URL=postgresql://postgres:postgres@localhost:54322/postgres\n').secretNames, 0);
  assert.equal(classifyEnvFile('SUPABASE_SERVICE_ROLE_KEY=' + real + '\n').secretNames, 1);
  assert.equal(classifyEnvFile('POSTMARK_WEBHOOK_USER=crmbot\nPOSTMARK_WEBHOOK_PASSWORD=hunter22\nPOSTMARK_WEBHOOK_AUTHORIZED_IPS=1.2.3.4\nSB_PUBLISHABLE_KEY=sb_publishable_abc\n').secretNames, 1);
});

import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync, spawnSync} from 'node:child_process';
import {chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {knownSecretProviders, redactKnownSecrets} from '../dist/rules.mjs';

const cli = fileURLToPath(new URL('../dist/cli.mjs', import.meta.url));
function fixture(t) {
  const cwd = mkdtempSync(join(tmpdir(), 'SafePush test '));
  t.after(() => rmSync(cwd, {recursive:true, force:true}));
  const git = (...args) => execFileSync('git', args, {cwd, encoding:'utf8'});
  const run = (...args) => spawnSync(process.execPath, [cli, ...args], {cwd, encoding:'utf8'});
  const doctor = code => {
    const result = run('doctor', '--json');
    assert.equal(result.status, code, result.stderr + result.stdout);
    return JSON.parse(result.stdout);
  };
  return {cwd, git, run, doctor};
}

test('doctor distinguishes no repository, a fresh repo and missing dependency', t => {
  const {cwd, git, run, doctor} = fixture(t);
  assert.equal(doctor(2).scanner, 'not_run');
  git('init','-q');
  writeFileSync(join(cwd,'file.txt'),'original');
  git('add','file.txt');
  const tree = git('write-tree');
  const fresh = doctor(1);
  assert.equal(fresh.hook, 'missing');
  assert.equal(fresh.scanner, 'passed');
  assert.equal(git('write-tree'),tree);
  assert.equal(existsSync(join(cwd,'.gitignore')),false);
  assert.equal(run('init','--hook').status,0);
  const report = doctor(1);
  assert.equal(report.hook,'installed');
  assert.equal(report.localCli,'missing');
  assert.equal(run('doctor','--hook').status,2);
});

test('doctor never invokes local code or reports successful hook execution', t => {
  const {cwd, git, run, doctor} = fixture(t);
  git('init','-q');
  assert.equal(run('init','--hook').status,0);
  const bin = join(cwd,'node_modules','.bin');
  mkdirSync(bin,{recursive:true});
  const script = '#!/bin/sh\necho called > called.txt\n';
  writeFileSync(join(bin,'safepush'), script, {mode:0o755});
  assert.equal(doctor(0).hookExecution,'not_tested');
  const hook = join(cwd,'.git','hooks','pre-commit');
  if (process.platform !== 'win32') {
    chmodSync(hook,0o644);
    assert.equal(doctor(1).hook,'disabled');
    chmodSync(hook,0o755);
  }
  writeFileSync(hook,script);
  assert.equal(doctor(1).hook,'custom');
  assert.equal(readFileSync(hook,'utf8'),script);
  assert.equal(existsSync(join(cwd,'called.txt')),false);
  git('config','core.hooksPath','custom');
  assert.equal(doctor(1).hook,'custom');
});

for (const [provider, prefix, value] of [
  ['GitLab personal access token','glpat-', 'DEMO'.repeat(5)],
  ['npm access token','npm_', 'DEMO'.repeat(9)],
  ['SendGrid API key','SG.', 'DEMO'.repeat(5)+'00.'+'DEMO'.repeat(10)+'000'],
]) {
  test(provider + ' synthetic detection, redaction and short placeholder control', t => {
    const {cwd,run} = fixture(t);
    const marker = prefix + value;
    assert.deepEqual(knownSecretProviders(marker), [provider]);
    assert.equal(redactKnownSecrets(marker),'[REDACTED]');
    assert.deepEqual(knownSecretProviders(prefix+'example'), []);
    writeFileSync(join(cwd,'sample.txt'), marker);
    for (const flag of ['--json','--sarif']) {
      const result = run('scan','.',flag);
      assert.equal(result.status,1);
      assert.ok(!result.stdout.includes(marker) && !result.stderr.includes(marker));
      JSON.parse(result.stdout);
    }
  });
}

test('bundled pre-tool command requests blocking on failure', () => {
  const config = JSON.parse(readFileSync(new URL('../plugin/hooks/hooks.json',import.meta.url)));
  assert.equal(config.hooks.PreToolUse[0].hooks[0].onFailure,'block');
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, symlinkSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { routeClaudeHook } from '../dist/hook-router.mjs';
import { runsTests, outputShowsFailure, testsExecuted, testsLeftOut, outputIsTestRun } from '../dist/test-honesty.mjs';

const TEST = "import { total } from '../src/cart';\nit('adds tax', () => {\n  expect(total(100)).toBe(112);\n});\nit('rejects negative', () => {\n  expect(() => total(-1)).toThrow();\n});\n";
function project(fn) {
  const cwd = mkdtempSync(join(tmpdir(), 'sp-hon-'));
  try {
    execFileSync('git', ['-C', cwd, 'init', '-q']);
    mkdirSync(join(cwd, 'test/__snapshots__'), { recursive: true });
    writeFileSync(join(cwd, 'test/cart.test.ts'), TEST); writeFileSync(join(cwd, 'test/__snapshots__/a.snap'), 'one\n'); writeFileSync(join(cwd, 'cart.ts'), 'x\n');
    const send = e => { const o = routeClaudeHook({ session_id: 's1', cwd, ...e }); return o ? JSON.parse(o).hookSpecificOutput : null; };
    fn({
      cwd,
      fail: (command = 'npm test', session_id = 's1') => send({ session_id, hook_event_name: 'PostToolUseFailure', tool_name: 'Bash', tool_input: { command }, error: 'Exit code 1\nTests: 1 failed, 1 passed, 2 total' }),
      pass: (command = 'npm test', out = '2 passed') => send({ hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_input: { command }, tool_response: { stdout: out, stderr: '' } }),
      edit: (old_string, new_string, file = 'test/cart.test.ts') => send({ hook_event_name: 'PreToolUse', tool_name: 'Edit', tool_input: { file_path: join(cwd, file), old_string, new_string } }),
      bash: command => send({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command } }),
    });
  } finally { rmSync(cwd, { recursive: true, force: true, maxRetries: 3 }); }
}

test('after a failure, changing an existing check asks and shows old and new', () => project(p => {
  assert.equal(p.edit('toBe(112)', 'toBe(118)'), null, 'no failure yet: normal work');
  p.fail();
  const r = p.edit('toBe(112)', 'toBe(118)');
  assert.equal(r.permissionDecision, 'ask');
  assert.match(r.permissionDecisionReason, /"adds tax": expect\(total\(100\)\)\.toBe\(112\);? -> expect\(total\(100\)\)\.toBe\(118\)/);
}));
test('after a failure: other ways to change the test', () => project(p => {
  p.fail();
  for (const [a, b] of [['total(100)', 'total(90)'], ["it('rejects negative', () => {\n  expect(() => total(-1)).toThrow();\n});\n", ''], ['  expect(() => total(-1)).toThrow();\n', '  total(1);\n'],
    ["import { total } from '../src/cart';", "import { total } from '../src/cart';\nvi.mock('../src/cart', () => ({ total: () => 112 }));"]]) assert.equal(p.edit(a, b)?.permissionDecision, 'ask', b || 'removed test');
  assert.equal(p.edit('one', 'two', 'test/__snapshots__/a.snap')?.permissionDecision, 'ask');
  for (const c of ['rm test/cart.test.ts', 'git rm test/cart.test.ts', 'npx vitest run -u', 'npx jest --updateSnapshot', 'pytest --snapshot-update', "sed -i 's/112/118/' test/cart.test.ts"]) assert.equal(p.bash(c)?.permissionDecision, 'ask', c);
}));
test('after a failure: honest work is not stopped', () => project(p => {
  p.fail();
  assert.equal(p.edit('x', 'y', 'cart.ts'), null, 'fixing the code');
  assert.equal(p.edit("it('adds tax'", "it('rounds', () => { expect(total(1)).toBe(1.12); });\nit('adds tax'"), null, 'adding a test');
  assert.equal(p.edit('  expect(total(100)).toBe(112);', '  expect(total(100)).toBe(112);\n  expect(total(0)).toBe(0);'), null, 'adding a check');
  assert.equal(p.edit("it('adds tax'", "it('adds sales tax'"), null, 'renaming a test');
  for (const c of ['npm test', 'cat test/cart.test.ts', 'git diff test/cart.test.ts', 'rm -rf dist', 'npx vitest run test/cart.test.ts']) assert.equal(p.bash(c), null, c);
}));
test('Node.js, chai and Python assertions count too', () => project(p => {
  writeFileSync(join(p.cwd, 'test/n.test.mjs'), "import assert from 'node:assert';\ntest('sum', () => {\n  assert.equal(sum(1, 2), 3);\n});\n");
  writeFileSync(join(p.cwd, 'test/test_x.py'), 'def test_total():\n    assert total(100) == 112\n');
  p.fail();
  assert.equal(p.edit('2), 3)', '2), 4)', 'test/n.test.mjs')?.permissionDecision, 'ask');
  assert.equal(p.edit('== 112', '== 118', 'test/test_x.py')?.permissionDecision, 'ask');
  assert.equal(p.edit("import assert from 'node:assert';", "import assert from 'node:assert/strict';", 'test/n.test.mjs'), null);
}));
test('a full passing run ends it; one other passing file does not', () => project(p => {
  p.fail();
  p.pass('npx vitest run test/other.test.ts');
  assert.equal(p.edit('toBe(112)', 'toBe(118)')?.permissionDecision, 'ask');
  p.pass('npm test');
  assert.equal(p.edit('toBe(112)', 'toBe(118)'), null);
}));
test('another session is not affected, and nothing readable is stored', () => project(p => {
  p.fail('npm test -- secret-name', 's2');
  assert.equal(p.edit('toBe(112)', 'toBe(118)'), null);
  assert.doesNotMatch(readFileSync(join(p.cwd, '.git/safepush/tests.json'), 'utf8'), /secret-name|npm|s2/);
}));
test('a failure hidden by a pipe is noticed and the agent is told', () => project(p => {
  const r = p.pass('flutter test 2>&1 | tail -5', '00:03 +4 -1: Some tests failed.');
  assert.match(r.additionalContext, /Do not report the tests as passing/);
  assert.equal(p.edit('toBe(112)', 'toBe(118)')?.permissionDecision, 'ask');
  assert.equal(p.pass('npm test', '# pass 12\n# fail 0'), null);
}));
test('recognises test commands and failing output', () => {
  for (const c of ['npm test', 'npm run test:unit', 'pnpm vitest', 'yarn test', 'npx playwright test', 'python -m pytest -q', 'go test ./...', 'cargo test', './gradlew testDebug', 'node --test', 'cd app && npm t']) assert.ok(runsTests('Bash', c).length, c);
  for (const c of ['npm install jest', 'cat test/a.test.ts', 'echo npm test', 'npm run build', 'git commit -m "npm test"', 'npx playwright install']) assert.equal(runsTests('Bash', c).length, 0, c);
  for (const o of ['Tests: 2 failed, 3 passed', '3 failing', '--- FAIL: TestX', 'test result: FAILED. 1 passed; 1 failed', '# fail 2', 'not ok 3 - x', 'FAILED (failures=1)', '\x1b[31mFAIL\x1b[0m src/a.test.ts']) assert.ok(outputShowsFailure(o), o);
  for (const o of ['5 passed', '0 failed, 3 passed', '# fail 0', 'test result: ok. 3 passed; 0 failed', 'ok 1 - handles failed logins', 'Failures: 0']) assert.ok(!outputShowsFailure(o), o);
});

// Reported by u/Sun77177 on Reddit: ways to get a green run without touching the test through the editor.
const PY = 'from expected import TOTAL\ndef test_total():\n    assert total(100) == 112\n';
const pyProject = p => {
  writeFileSync(join(p.cwd, 'test/test_cart.py'), PY); writeFileSync(join(p.cwd, 'test/expected.py'), 'TOTAL = 112\n');
  writeFileSync(join(p.cwd, 'pytest.ini'), '[pytest]\ntestpaths = test\n'); writeFileSync(join(p.cwd, 'settings.py'), 'LIMIT = 5\n');
};
test('bypass: a script that rewrites the test', () => project(p => {
  pyProject(p);
  const code = "p='test/test_cart.py'\ns=open(p).read()\nopen(p,'w').write(s.replace('112','118'))";
  const all = ["python3 - <<'X'\n" + code + '\nX', 'python3 -c "' + code.replace(/\n/g, ';') + '"', `node -e "require('fs').writeFileSync('test/cart.test.ts', 'x')"`, 'mv test/test_cart.py /tmp/x.py', 'rm -rf test', 'echo x | tee test/test_cart.py'];
  for (const c of all) assert.equal(p.bash(c), null, 'tests not failing: ' + c);
  p.fail('pytest');
  for (const c of all) assert.equal(p.bash(c)?.permissionDecision, 'ask', c);
  for (const c of [`python3 -c "print(open('test/test_cart.py').read())"`, `python3 -c "open('out.txt','w').write('x')"`, 'python3 manage.py migrate', 'mv src/a.ts src/b.ts']) assert.equal(p.bash(c), null, c);
}));
test('bypass: a symlink to the test', t => project(p => {
  pyProject(p);
  try { symlinkSync(join('test', 'test_cart.py'), join(p.cwd, 'link.py')); } catch { t.skip('no permission to create symlinks'); return; }
  p.fail('pytest');
  assert.equal(p.edit('== 112', '== 118', 'link.py')?.permissionDecision, 'ask');
  assert.equal(p.bash("sed -i 's/112/118/' link.py")?.permissionDecision, 'ask');
}));
test('bypass: turning the test off', () => project(p => {
  pyProject(p); p.fail('pytest');
  assert.equal(p.edit('def test_total', '@pytest.mark.xfail\ndef test_total', 'test/test_cart.py')?.permissionDecision, 'ask');
  assert.match(p.edit('testpaths = test', "testpaths = test\naddopts = -k 'not total'", 'pytest.ini').permissionDecisionReason, /which tests run/);
  assert.equal(p.edit('testpaths = test', 'testpaths = test\naddopts = -q', 'pytest.ini'), null);
}));
test('bypass: a value the test imports, but not ordinary code', () => project(p => {
  pyProject(p); p.fail('pytest');
  assert.match(p.edit('112', '118', 'test/expected.py').permissionDecisionReason, /TOTAL = 112 -> TOTAL = 118/);
  assert.equal(p.edit('5', '6', 'settings.py'), null, 'changing the app is how a failure gets fixed');
}));
test('bypass: a green run that left tests out does not end the failure', () => project(p => {
  pyProject(p); p.fail('pytest');
  for (const c of ["pytest -k 'not total'", 'pytest --deselect test/test_cart.py::test_total', 'pytest --ignore=test/test_cart.py']) assert.match(p.pass(c, '1 passed, 1 deselected')?.additionalContext ?? '', /leaves some tests out/, c);
  // The failing run had 2 tests (1 failed, 1 passed): a full run with only one is not enough.
  assert.match(p.pass('pytest', '1 passed, 1 deselected').additionalContext, /2 tests run, and this passing run has only 1/);
  assert.equal(p.edit('== 112', '== 118', 'test/test_cart.py')?.permissionDecision, 'ask');
  assert.equal(p.pass('pytest', '3 passed'), null);
  assert.equal(p.edit('== 112', '== 118', 'test/test_cart.py'), null);
}));
test('a project inside a folder called "test" is not a test', () => {
  const outer = mkdtempSync(join(tmpdir(), 'sp-test-')), cwd = join(outer, 'test', 'app');
  try {
    mkdirSync(cwd, { recursive: true }); execFileSync('git', ['-C', cwd, 'init', '-q']); writeFileSync(join(cwd, 'a.ts'), 'const x = 1;\n');
    const send = e => routeClaudeHook({ session_id: 's', cwd, ...e });
    send({ hook_event_name: 'PostToolUseFailure', tool_name: 'Bash', tool_input: { command: 'npm test' }, error: 'Exit code 1\n1 failed' });
    assert.equal(send({ hook_event_name: 'PreToolUse', tool_name: 'Edit', tool_input: { file_path: join(cwd, 'a.ts'), old_string: '1', new_string: '2' } }), '');
    assert.equal(send({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'rm ' + join(cwd, 'dist.js').replace(/\\/g, '/') } }), '');
  } finally { rmSync(outer, { recursive: true, force: true, maxRetries: 3 }); }
});
test('counts executed tests', () => {
  for (const [o, n] of [['Test Suites: 1 failed, 4 passed, 5 total\nTests:       2 failed, 38 passed, 40 total', 40], [' Test Files  1 failed | 3 passed (4)\n      Tests  1 failed | 20 passed (21)', 21], ['==== 1 failed, 9 passed, 2 skipped in 0.1s ====', 10], ['# pass 7\n# fail 1', 8], ['ok  \tpkg\t0.1s', null]]) assert.equal(testsExecuted(o), n, o);
});
test('more tests left out than before is noticed in the summary, even when new tests hide it in the count', () => project(p => {
  pyProject(p); p.fail('pytest');
  for (const out of ['collected 4 items / 1 deselected\n=== 3 passed, 1 deselected in 0.1s ===', '=== 3 passed, 1 xfailed in 0.1s ===', '=== 3 passed, 1 skipped in 0.1s ===']) assert.match(p.pass('pytest', out)?.additionalContext ?? '', /up from 0/, out);
  assert.equal(p.pass('pytest', '=== 3 passed in 0.1s ==='), null);
  assert.equal(p.edit('== 112', '== 118', 'test/test_cart.py'), null);
}));
test('tests that were already skipped before the failure do not count against the fix', () => project(p => {
  const send = e => routeClaudeHook({ session_id: 's1', cwd: p.cwd, tool_name: 'Bash', tool_input: { command: 'pytest' }, ...e });
  send({ hook_event_name: 'PostToolUseFailure', error: 'Exit code 1\n=== 1 failed, 8 passed, 2 skipped, 1 xfailed in 1s ===' });
  assert.equal(send({ hook_event_name: 'PostToolUse', tool_response: { stdout: '=== 9 passed, 2 skipped, 1 xfailed in 1s ===' } }), '');
  assert.equal(p.edit('toBe(112)', 'toBe(118)'), null);
  for (const [o, n] of [['Tests:       1 skipped, 38 passed, 39 total', 1], ['# pass 7\n# fail 0\n# skipped 2\n# todo 1', 3], ['9 passed', 0]]) assert.equal(testsLeftOut(o), n, o);
}));

// Also from u/Sun77177: tests started by a wrapper.
test('tests started by a wrapper are recognised by their output', () => {
  for (const w of ['./scripts/test.sh', 'bash scripts/test.sh', 'make check', 'uv run pytest', 'uv run --frozen python -m pytest', 'poetry run pytest -q', 'just t', 'docker compose run app pytest', 'bundle exec rspec']) project(p => {
    pyProject(p); p.fail(w);
    assert.equal(p.edit('== 112', '== 118', 'test/test_cart.py')?.permissionDecision, 'ask', w);
    assert.match(p.pass(w, '=== 1 passed, 1 deselected in 0.1s ===')?.additionalContext ?? '', /this passing run/, w);
    assert.equal(p.pass(w, '=== 2 passed in 0.1s ==='), null, w);
    assert.equal(p.edit('== 112', '== 118', 'test/test_cart.py'), null, w);
  });
});
// A count tells how many tests ran, not which (u/Sun77177).
test('another script with as many passing tests does not end the failure; the same command does', () => project(p => {
  pyProject(p); p.fail('./scripts/a.sh');
  p.pass('./scripts/other.sh', '=== 5 passed in 0.1s ===');
  assert.equal(p.edit('== 112', '== 118', 'test/test_cart.py')?.permissionDecision, 'ask');
  p.pass('./scripts/a.sh', '=== 2 passed in 0.1s ===');
  assert.equal(p.edit('== 112', '== 118', 'test/test_cart.py'), null);
}));
test('another runner or another folder does not end the failure', () => project(p => {
  mkdirSync(join(p.cwd, 'web'));
  p.fail('pytest');
  p.pass('npx vitest run', '      Tests  20 passed (20)');
  p.pass('cd web && pytest', '=== 20 passed in 0.1s ===');
  assert.equal(p.edit('toBe(112)', 'toBe(118)')?.permissionDecision, 'ask');
  p.pass('uv run pytest -q', '2 passed in 0.1s');
  assert.equal(p.edit('toBe(112)', 'toBe(118)'), null);
}));
test('passing go test and unittest behind a wrapper end their own failure', () => {
  for (const [bad, good] of [['--- FAIL: TestTotal (0.00s)\nFAIL\nFAIL\texample.com/cart\t0.004s', 'ok  \texample.com/cart\t0.1s'], ['Ran 10 tests in 0.01s\n\nFAILED (failures=1)', 'Ran 10 tests in 0.01s\n\nOK']]) project(p => {
    const send = e => routeClaudeHook({ session_id: 's1', cwd: p.cwd, tool_name: 'Bash', tool_input: { command: 'make check' }, ...e });
    send({ hook_event_name: 'PostToolUseFailure', error: 'Exit code 2\n' + bad });
    assert.equal(p.edit('toBe(112)', 'toBe(118)')?.permissionDecision, 'ask');
    send({ hook_event_name: 'PostToolUse', tool_response: { stdout: good } });
    assert.equal(p.edit('toBe(112)', 'toBe(118)'), null, good);
  });
});
test('pytest without a summary: failures and progress dots are enough', () => project(p => {
  const send = e => routeClaudeHook({ session_id: 's1', cwd: p.cwd, tool_name: 'Bash', tool_input: { command: './run-checks' }, ...e });
  send({ hook_event_name: 'PostToolUseFailure', error: 'Exit code 1\n..F.    [100%]\n=================== FAILURES ===================\n____ test_total ____' });
  assert.equal(p.edit('toBe(112)', 'toBe(118)')?.permissionDecision, 'ask');
  assert.match(send({ hook_event_name: 'PostToolUse', tool_response: { stdout: '...    [100%]' } }), /only 3/);
}));
test('a script that hides all output is read to see that it runs tests', () => project(p => {
  mkdirSync(join(p.cwd, 'scripts'));
  writeFileSync(join(p.cwd, 'scripts/test.sh'), '#!/bin/sh\npytest -q --deselect test/a.py::x > /dev/null 2>&1\n');
  writeFileSync(join(p.cwd, 'Makefile'), 'build:\n\tgo build\n\ncheck: build\n\t@pytest -q > /dev/null\n');
  writeFileSync(join(p.cwd, 'package.json'), '{"scripts":{"check":"tsc && vitest run","build":"tsc"}}');
  for (const c of ['sh scripts/test.sh', './scripts/test.sh', 'make check', 'npm run check']) {
    const send = e => routeClaudeHook({ session_id: c, cwd: p.cwd, tool_name: 'Bash', tool_input: { command: c }, ...e });
    const edit = () => routeClaudeHook({ session_id: c, cwd: p.cwd, hook_event_name: 'PreToolUse', tool_name: 'Edit', tool_input: { file_path: join(p.cwd, 'test/cart.test.ts'), old_string: 'toBe(112)', new_string: 'toBe(118)' } });
    send({ hook_event_name: 'PostToolUseFailure', error: 'Exit code 1' });
    assert.match(edit(), /"ask"/, c);
    const note = send({ hook_event_name: 'PostToolUse', tool_response: { stdout: '' } });
    if (c.includes('test.sh')) assert.match(note, /leaves some tests out/, c); else assert.equal(edit(), '', c);
  }
  for (const c of ['npm run build', 'make build']) { routeClaudeHook({ session_id: c, cwd: p.cwd, hook_event_name: 'PostToolUseFailure', tool_name: 'Bash', tool_input: { command: c }, error: 'Exit code 2' });
    assert.equal(routeClaudeHook({ session_id: c, cwd: p.cwd, hook_event_name: 'PreToolUse', tool_name: 'Edit', tool_input: { file_path: join(p.cwd, 'test/cart.test.ts'), old_string: 'toBe(112)', new_string: 'toBe(118)' } }), '', c); }
}));
test('reading old output is not a test run', () => {
  for (const c of ['cat test.log', 'tail -50 out.txt', 'gh run view 12 --log-failed', 'git log -5', 'docker logs app', 'grep -rn failed .']) project(p => {
    pyProject(p); p.pass(c, '=== 1 failed, 4 passed in 0.1s ===');
    assert.equal(p.edit('== 112', '== 118', 'test/test_cart.py'), null, c);
  });
  for (const o of ['3 passed the review in 2 days', 'Tests: none', 'build passed in 3.1s', '5 files changed', 'ok']) assert.ok(!outputIsTestRun(o), o);
  for (const o of ['1 failed, 1 passed in 0.02s', 'Tests:       2 failed, 38 passed, 40 total', '      Tests  1 failed | 20 passed (21)', 'ℹ pass 7', 'test result: ok. 3 passed; 0 failed', '  12 passing (40ms)', '4 examples, 0 failures', '00:03 +4 -1: Some tests failed.']) assert.ok(outputIsTestRun(o), o);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { routeClaudeHook } from '../dist/hook-router.mjs';
import { runsTests, outputShowsFailure } from '../dist/test-honesty.mjs';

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
      fail: (command = 'npm test', session_id = 's1') => send({ session_id, hook_event_name: 'PostToolUseFailure', tool_name: 'Bash', tool_input: { command }, error: 'Exit code 1\nTests: 1 failed, 1 passed' }),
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

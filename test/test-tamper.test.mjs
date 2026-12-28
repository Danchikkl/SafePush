import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { testWeakening } from '../dist/test-tamper.mjs';
import { reviewChangeSet, testsWorthALook, downgradeGuard } from '../dist/downgrade-guard.mjs';
import { evaluateClaudeHook } from '../dist/claude-hook.mjs';

const base = `describe('cart', () => {
  it('adds tax', () => {
    expect(total(100)).toBe(112);
    expect(items()).toHaveLength(1);
  });
  it('rejects negative', () => {
    expect(() => total(-1)).toThrow('negative');
  });
});
`;

test('newly skipped test is named; existing skips are ignored', () => {
  const after = base.replace("it('adds tax'", "it.skip('adds tax'");
  assert.deepEqual(testWeakening(base, after), ['skips test "adds tax"']);
  assert.deepEqual(testWeakening(after, after.replace('112', '113')), []);
});

test('pytest: decorator skip and removed asserts', () => {
  const py = 'def test_total():\n    assert total(100) == 112\n    assert total(0) == 0\n\ndef test_neg():\n    assert raises()\n';
  assert.deepEqual(testWeakening(py, py.replace('def test_total', '@pytest.mark.skip(reason="flaky")\ndef test_total')), ['skips test "test_total"']);
  assert.deepEqual(testWeakening(py, py.replace('    assert total(0) == 0\n', '')), [], 'one assertion fewer is normal refactoring');
  assert.deepEqual(testWeakening(py, py.replace('    assert total(100) == 112\n    assert total(0) == 0\n', '    total(100)\n')), ['removes every assertion from "test_total", so it can no longer fail']);
  assert.deepEqual(testWeakening(py, py.replace('def test_total', '@pytest.mark.skipif(sys.platform == "win32", reason="posix")\ndef test_total')), []);
});

test('strict matcher replaced by a loose one', () => {
  const after = base.replace('expect(total(100)).toBe(112);', 'expect(total(100)).toBeTruthy();');
  assert.deepEqual(testWeakening(base, after), ['replaces a strict assertion with a loose one in "adds tax"']);
});

test('changed expected value next to a code change is worth a look, not a regression', () => {
  const after = base.replace('toBe(112)', 'toBe(118)');
  assert.deepEqual(testWeakening(base, after, true), []);
  const set = [{ path: 'src/cart.ts', before: 'const TAX = 0.12', after: 'const TAX = 0.18' }, { path: 'test/cart.test.ts', before: base, after }];
  assert.equal(reviewChangeSet(set).length, 0);
  assert.deepEqual(testsWorthALook(set), [{ file: 'test/cart.test.ts', changes: ['changes an expected value in "adds tax" in the same change as the code it tests'] }]);
  assert.deepEqual(testsWorthALook(set.slice(1)), []);
  assert.deepEqual(testWeakening('', after.replace("it('adds", "it.skip('adds")), [], 'new test files are never weaker');
});

test('hook names the test for an Edit by applying it to the file on disk', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sp-tt-'));
  mkdirSync(join(dir, 'test'));
  writeFileSync(join(dir, 'test/cart.test.ts'), base);
  const d = downgradeGuard('Edit', { file_path: join(dir, 'test/cart.test.ts'), old_string: "it('rejects negative'", new_string: "it.skip('rejects negative'" }, dir);
  assert.equal(d?.decision, 'ask');
  assert.match(d.reason, /skips test "rejects negative"/);
});

test('git commit asks when staged changes loosen a test', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sp-tc-'));
  const git = (...a) => execFileSync('git', ['-C', dir, '-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...a], { stdio: 'pipe' });
  git('init', '-q');
  mkdirSync(join(dir, 'test'));
  writeFileSync(join(dir, 'cart.js'), 'export const TAX = 0.12;\n');
  writeFileSync(join(dir, 'test/cart.test.js'), base);
  git('add', '.'); git('commit', '-q', '-m', 'init');
  writeFileSync(join(dir, 'cart.js'), 'export const TAX = 0.18;\n');
  writeFileSync(join(dir, 'test/cart.test.js'), base.replace('expect(total(100)).toBe(112);', 'expect(total(100)).toBeDefined();'));
  git('add', '.');
  const d = evaluateClaudeHook({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'git commit -m "fix tax"' }, cwd: dir }, dir);
  assert.equal(d?.decision, 'ask');
  assert.match(d.reason, /loose one in "adds tax"/);
});

test('a test turned into a describe group with its own tests is not "every assertion removed"', () => {
  const before = "it('rejects malformed input', () => {\n  expect(f(-1)).toThrow();\n});\n";
  const after = "describe('rejects malformed input', () => {\n  it('negative', () => {\n    expect(f(-1)).toThrow();\n  });\n});\n";
  assert.deepEqual(testWeakening(before, after), []);
  assert.deepEqual(testWeakening(after, after.replace("describe('rejects", "describe.skip('rejects")), ['skips test "rejects malformed input"']);
});

test('Node.js assertions: strict to loose, and removed', () => {
  const t = "test('sum', () => {\n  assert.equal(sum(1, 2), 3);\n});\n";
  assert.deepEqual(testWeakening(t, t.replace('assert.equal(sum(1, 2), 3)', 'assert.ok(sum(1, 2))')), ['replaces a strict assertion with a loose one in "sum"']);
  assert.deepEqual(testWeakening(t, t.replace('assert.equal(sum(1, 2), 3)', 'sum(1, 2)')), ['removes every assertion from "sum", so it can no longer fail']);
  assert.deepEqual(testWeakening(t, t.replace('3)', '3, "adds")')), []);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { routeClaudeHook } from '../dist/hook-router.mjs';

// Nothing here is ever executed: every command is only text given to the hook.
const cwd = mkdtempSync(join(tmpdir(), 'sp-del-'));
test.after(() => rmSync(cwd, { recursive: true, force: true }));
const hook = (tool_name, tool_input) => {
  const out = routeClaudeHook({ hook_event_name: 'PreToolUse', tool_name, tool_input, cwd });
  return out ? JSON.parse(out).hookSpecificOutput : { permissionDecision: 'allow', permissionDecisionReason: '' };
};
const run = (command, tool = 'Bash') => hook(tool, { command }).permissionDecision;
const script = (content, name = 'clean.sh') => hook('Write', { file_path: join(cwd, name), content }).permissionDecision;

test('the real incident: a script deletes "$BUILD_DIR"/* and nothing sets BUILD_DIR', () => {
  const r = hook('Write', { file_path: join(cwd, 'clean.sh'), content: '#!/bin/bash\necho cleaning\nrm -rf "$BUILD_DIR"/*\n' });
  assert.equal(r.permissionDecision, 'ask');
  assert.match(r.permissionDecisionReason, /If BUILD_DIR is empty/); assert.match(r.permissionDecisionReason, /\$\{BUILD_DIR:\?\}/);
});
test('asks: an empty variable would delete a disk or system folder', () => {
  for (const c of ['rm -rf "$BUILD_DIR"/*', 'rm -rf $DIR/', 'rm -fr "${OUT}/"*', 'rm -r --force "$A/"', 'rm -rf "$A$B/*"', 'sudo rm -rf "$PREFIX/usr"', 'cd x && rm -rf "$D"/*',
    'D="$1"; rm -rf "$D"/*', 'D=; rm -rf "$D"/*', 'find "$D/" -delete', 'bash -c \'rm -rf "$D"/*\'']) assert.equal(run(c), 'ask', c);
  for (const c of ['Remove-Item -Recurse -Force "$dir\\*"', 'Remove-Item "$env:BUILD\\*" -Recurse', 'rm -r -fo $out\\', '$d = $args[0]; ri "$d\\*" -rec'])
    assert.equal(run(c, 'PowerShell'), 'ask', c);
});
test('blocks: a disk, home folder or system folder by name', () => {
  for (const c of ['rm -rf /', 'rm -rf /*', 'sudo rm -rf --no-preserve-root /', 'rm -rf ~', 'rm -rf ~/*', 'rm -rf "$HOME"', 'rm -rf ${HOME}/*', 'rm -rf /etc', 'rm -rf /home/user', 'rm -rf dist /usr/', 'find / -delete'])
    assert.equal(run(c), 'deny', c);
  for (const c of ['Remove-Item -Recurse -Force C:\\', 'Remove-Item C:\\* -Recurse', 'Remove-Item -Recurse $HOME', 'Remove-Item -Recurse -Path $env:USERPROFILE', 'ri -r C:\\Users\\Users', 'cmd /c rd /s /q C:\\'])
    assert.equal(run(c, 'PowerShell'), 'deny', c);
});
test('everyday cleanup passes', () => {
  for (const c of ['rm -rf dist', 'rm -rf node_modules package-lock.json', 'rm -rf ./build/*', 'rm -rf /tmp/work-123', 'rm -rf "$DIR"', 'rm -rf "$DIR/cache"', 'rm -rf "$ROOT/$NAME"', 'rm -rf ""', 'HOME=$(mktemp -d); rm -rf "$HOME"', 'rm -rf "${DIR:?}"/*', 'rm -rf "${DIR:-dist}"/*',
    'DIR=dist; rm -rf "$DIR"/*', 'T=$(mktemp -d); rm -rf "$T"/*', 'rm -rf ~/.cache/pip', 'rm -rf /var/lib/apt/lists/*', 'rm -f "$DIR"/*.log', 'rm "$DIR"/a', 'rm -rf "$PWD"/dist', 'set -u; rm -rf "$DIR"/*',
    '[ -n "$DIR" ] && rm -rf "$DIR"/*', 'find / -name "*.pyc" -delete', 'find . -delete', 'echo "rm -rf /"', 'git commit -m "never run rm -rf /"', 'grep -r foo /', 'rm -rf /home/user/project/dist'])
    assert.equal(run(c), 'allow', c);
  for (const c of ['Remove-Item -Recurse -Force dist', 'Remove-Item -Recurse -Force .\\build\\*', '$d = "dist"; Remove-Item "$d\\*" -Recurse', 'if (-not $d) { throw "x" }; Remove-Item "$d\\*" -Recurse', 'Remove-Item "$d\\*"', 'Remove-Item C:\\work\\dist -Recurse'])
    assert.equal(run(c, 'PowerShell'), 'allow', c);
});
test('scripts: context counts, other files and old lines do not', () => {
  assert.equal(script('#!/usr/bin/env bash\nset -euo pipefail\nrm -rf "$BUILD_DIR"/*\n'), 'allow');
  assert.equal(script('BUILD_DIR="$(pwd)/build"\nrm -rf "$BUILD_DIR"/*\n'), 'allow');
  assert.equal(script('rm -rf /\n'), 'deny');
  assert.equal(script('Remove-Item -Recurse -Force "$dir\\*"\n', 'clean.ps1'), 'ask');
  assert.equal(script('clean:\n\trm -rf $(OUT)/*\n', 'Makefile'), 'ask');
  assert.equal(script('OUT := build\nclean:\n\trm -rf $(OUT)/*\n', 'Makefile'), 'allow');
  assert.equal(script('Never run `rm -rf "$DIR"/*`.\n', 'README.md'), 'allow');
  const f = join(cwd, 'old.sh');
  writeFileSync(f, '#!/bin/sh\nrm -rf "$OLD"/*\necho one\n');
  const edit = (old_string, new_string) => hook('Edit', { file_path: f, old_string, new_string }).permissionDecision;
  assert.equal(edit('echo one', 'echo two'), 'allow', 'an old line is not this edit');
  assert.equal(edit('echo one', 'rm -rf "$NEW"/*'), 'ask');
  assert.equal(edit('echo one', 'NEW=out\nrm -rf "$NEW"/*'), 'allow');
});
test('can be turned off', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sp-off-'));
  writeFileSync(join(dir, '.safepush.json'), '{"guards":{"deletes":false}}');
  assert.equal(routeClaudeHook({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'rm -rf "$D"/*' }, cwd: dir }), '');
  rmSync(dir, { recursive: true, force: true });
});

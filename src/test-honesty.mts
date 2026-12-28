/**
 * "The test failed, so the agent changed the test."
 *
 * Changing an expected value is normal work, so asking every time would be noise. What matters is
 * the order: a test fails, and the next thing the agent touches is the test, not the code. SafePush
 * remembers only that tests are failing in this session, and asks when, during that time, an existing
 * check is changed or removed, something is mocked, a snapshot is updated or a test file is deleted.
 * New tests and edits while tests pass are never stopped.
 *
 * State is kept in .git/safepush/tests.json: a time and two hashes per session. No commands, file
 * names or output. Without a Git repository there is no state and no question.
 */
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { editedFile } from './edit.mjs';
import { gitExec } from './git.mjs';
import { redactKnownSecrets } from './rules.mjs';
import { isShellTool, parseCommand, type ShellCommand } from './shell.mjs';
import { changedChecks, TEST_FILE } from './test-tamper.mjs';

type Json = Record<string, unknown>;
type State = Record<string, { at: number; run: string }>;
const MAX_AGE = 12 * 3600_000;
const SUPPORT_FILE = /(?:^|[\\/])(?:__snapshots__|__fixtures__|fixtures|testdata|golden)[\\/]|\.snap$|(?:^|[\\/])conftest\.py$/i;
const MOCK = /\b(?:vi|jest)\.(?:mock|doMock|spyOn)\s*\(|\bmock\.patch\b|@patch\b|\bmonkeypatch\.setattr\b|\bpage\.(?:evaluate|addInitScript|addScriptTag|addStyleTag|route)\s*\(|\bsinon\.(?:stub|replace)\s*\(/g;
const UPDATE = /^(?:-u|--update|--updateSnapshot|--update-snapshots|--snapshot-update|--update-goldens|--accept)$/;

const RUNNER = /^(?:jest|vitest|mocha|ava|pytest|py\.test|rspec|phpunit|tox|nox|ctest|playwright|cypress)$/;
function testRun(c: ShellCommand): boolean {
  const args = c.args.filter(a => !a.startsWith('-')), first = args[0] ?? '';
  if (RUNNER.test(c.name)) return c.name !== 'playwright' && c.name !== 'cypress' || /^(?:test|run)$/.test(first);
  if (/^(?:npm|pnpm|yarn|bun)$/.test(c.name)) return /^(?:t|test|test:[\w:-]+)$/.test(first === 'run' ? args[1] ?? '' : first) || (/^(?:exec|dlx)$/.test(first) || c.name !== 'npm') && RUNNER.test(first === 'exec' ? args[1] ?? '' : first);
  if (/^(?:npx|bunx|pnpx)$/.test(c.name)) {
    const i = c.args.indexOf(first);
    return RUNNER.test(first) && testRun({ ...c, name: first, args: c.args.slice(i + 1) });
  }
  if (/^(?:go|cargo|flutter|dart|dotnet|swift|deno|mix|make|rails)$/.test(c.name)) return first === 'test' || c.name === 'cargo' && first === 'nextest';
  if (/^(?:gradle|gradlew|gradlew\.bat|mvn|mvnw)$/.test(c.name)) return args.some(a => /(?:^|:)(?:test\w*|check|verify)$/i.test(a));
  if (/^python[\d.]*$/.test(c.name)) return c.args.some((a, i) => a === '-m' && /^(?:pytest|unittest)$/.test(c.args[i + 1] ?? ''));
  return c.name === 'node' && c.args.includes('--test');
}
export function runsTests(tool: string, command: string): ShellCommand[] {
  return (parseCommand(tool, command) ?? []).filter(testRun);
}
const FAILED = /\b[1-9]\d*\s+(?:tests?\s+)?(?:failed|failing|failures?)\b|\bfailures?[:=]\s*[1-9]|^\s*(?:FAIL|FAILED)\b(?!\s*[:=]?\s*0)|^not ok\b|^#\s*fail\s+[1-9]|^--- FAIL:|\bSome tests failed\b|\btest result: FAILED\b/im;
export const outputShowsFailure = (text: string) => FAILED.test(text.replace(/\x1b\[[0-9;]*m/g, ''));

const hash = (text: string) => createHash('sha256').update(text).digest('hex').slice(0, 16);
function stateFile(repo: string): string {
  const dir = join(String(gitExec(repo, ['rev-parse', '--absolute-git-dir'], { encoding: 'utf8' })).trim(), 'safepush');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return join(dir, 'tests.json');
}
function load(file: string): State {
  try {
    const all = JSON.parse(readFileSync(file, 'utf8')) as State;
    return Object.fromEntries(Object.entries(all).filter(([, v]) => typeof v?.at === 'number' && Date.now() - v.at < MAX_AGE).slice(-50));
  } catch { return {}; }
}
const text = (v: unknown): string => typeof v === 'string' ? v : v && typeof v === 'object' ? ['stdout', 'stderr', 'output', 'content'].map(k => text((v as Json)[k])).join('\n') : '';

/** After a shell command: remembers whether tests are failing. Returns a note for the agent when a failure was reported as success. */
export function recordTestRun(event: Json, tool: string, input: Json, repo: string | null, failedCall: boolean): string | null {
  if (!isShellTool(tool) || typeof input.command !== 'string') return null;
  const runs = runsTests(tool, input.command);
  if (!runs.length) return null;
  const output = text(failedCall ? event.error : event.tool_response);
  const failing = failedCall ? outputShowsFailure(output) || runs.length === 1 && !/command not found|not recognized|ENOENT|No such file/i.test(output) : outputShowsFailure(output);
  try {
    if (repo) {
      const file = stateFile(repo), state = load(file), session = hash(String(event.session_id ?? ''));
      const run = hash(JSON.stringify(runs.map(r => [r.name, r.args])));
      // One passing file does not clear a failure somewhere else: only the same run or a full run does.
      const narrow = runs.some(r => r.args.some(a => /[\\/]|\.\w+$|::/.test(a) || /^(?:-t|-k|-g|-run|--grep|--testNamePattern|--filter)\b/.test(a)));
      if (failing) state[session] = { at: Date.now(), run };
      else if (state[session] && (!narrow || state[session].run === run)) delete state[session];
      writeFileSync(file, JSON.stringify(state), { mode: 0o600 });
    }
  } catch { /* state is a help, never a reason to fail */ }
  return failing && !failedCall
    ? 'SafePush: this output shows failing tests, although the command itself reported success (for example because of a pipe or "|| true"). Do not report the tests as passing.' : null;
}
function testsAreFailing(repo: string | null, session: string): boolean {
  if (!repo) return false;
  try { return !!load(stateFile(repo))[hash(session)]; } catch { return false; }
}

const clean = (s: string) => redactKnownSecrets(s).replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, ' ').slice(0, 110);
const ask = (what: string) => ({ decision: 'ask' as const, reason:
  'SafePush: a test failed, and now the agent changes the test instead of the code.\n' + what + '\n' +
  'If the old check was right, fix the code. Approve only if the requirement really changed or the test was wrong.' });

export function testHonestyGuard(tool: string, input: Json, cwd: string, repo: string | null, session: string): { decision: 'ask'; reason: string } | null {
  if (isShellTool(tool) && typeof input.command === 'string') {
    const parsed = parseCommand(tool, input.command);
    if (!parsed) return null;
    const touches = (a: string) => TEST_FILE.test(a) || SUPPORT_FILE.test(a);
    const removed = parsed.find(c => (/^(?:rm|del|erase|ri|Remove-Item)$/i.test(c.name) || c.name === 'git' && c.args[0] === 'rm') && c.args.some(touches));
    const rewritten = parsed.find(c => c.outputs.some(touches) || (/^(?:sed|perl)$/.test(c.name) && c.args.some(a => /^-\w*i/.test(a)) && c.args.some(touches)));
    const updated = parsed.find(c => testRun(c) && c.args.some(a => UPDATE.test(a)));
    if (!removed && !rewritten && !updated || !testsAreFailing(repo, session)) return null;
    return ask(removed ? 'It deletes ' + clean(removed.args.find(touches) ?? 'a test file') + '.'
      : updated ? 'It updates the stored snapshots to match the new output.' : 'It rewrites a test file from the shell.');
  }
  const change = editedFile(tool, input, cwd);
  if (!change || !change.before || change.before === change.after) return null;
  const isTest = TEST_FILE.test(change.file) && !SUPPORT_FILE.test(change.file);
  if (!isTest && !SUPPORT_FILE.test(change.file)) return null;
  const mocks = (s: string) => (s.match(MOCK) ?? []).length;
  const parts = isTest ? changedChecks(change.before, change.after).map(c => clean(c)) : ['It changes test data: ' + clean(change.file.split(/[\\/]/).slice(-2).join('/'))];
  if (isTest && mocks(change.after) > mocks(change.before)) parts.push('It replaces part of the app with a mock, or changes the page from inside the test.');
  return parts.length && testsAreFailing(repo, session) ? ask(parts.slice(0, 3).join('\n')) : null;
}

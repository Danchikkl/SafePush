/**
 * "The test failed, so the agent changed the test."
 *
 * Changing an expected value is normal work, so asking every time would be noise. What matters is
 * the order: a test fails, and the next thing the agent touches is the test, not the code. SafePush
 * remembers only that tests are failing in this session, and asks when, during that time, an existing
 * check is changed or removed, something is mocked, a snapshot is updated or a test file is deleted.
 * New tests and edits while tests pass are never stopped.
 *
 * It also asks before the failing test is left out of the run by a config file, and does not believe a
 * passing run that leaves tests out or runs fewer of them than the failing one did.
 *
 * State is kept in .git/safepush/tests.json: a time, two test counts and three hashes per session. No commands, file
 * names or output. Without a Git repository there is no state and no question.
 */
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { editedFile } from './edit.mjs';
import { gitExec } from './git.mjs';
import { redactKnownSecrets } from './rules.mjs';
import { isShellTool, onlyLooks, parseCommand } from './shell.mjs';
import { changedChecks, TEST_FILE, testWeakening } from './test-tamper.mjs';
const MAX_AGE = 12 * 3600_000;
const SUPPORT_FILE = /(?:^|[\\/])(?:__snapshots__|__fixtures__|fixtures|testdata|golden)[\\/]|\.snap$|(?:^|[\\/])conftest\.py$/i;
const MOCK = /\b(?:vi|jest)\.(?:mock|doMock|spyOn)\s*\(|\bmock\.patch\b|@patch\b|\bmonkeypatch\.setattr\b|\bpage\.(?:evaluate|addInitScript|addScriptTag|addStyleTag|route)\s*\(|\bsinon\.(?:stub|replace)\s*\(/g;
const UPDATE = /^(?:-u|--update|--updateSnapshot|--update-snapshots|--snapshot-update|--update-goldens|--accept)$/;
const RUNNER = /^(?:jest|vitest|mocha|ava|pytest|py\.test|rspec|phpunit|tox|nox|ctest|playwright|cypress)$/;
/** Tools that only start another command: uv run pytest, poetry run pytest, bundle exec rspec. */
const STARTERS = { uv: /^run$/, poetry: /^run$/, pipenv: /^run$/, pdm: /^run$/, hatch: /^run$/, rye: /^run$/, pixi: /^run$/, bundle: /^exec$/ };
function testRun(c) {
    const start = STARTERS[c.name];
    if (start) {
        const at = c.args.findIndex(a => start.test(a));
        const next = at < 0 ? -1 : c.args.findIndex((a, i) => i > at && (RUNNER.test(a) || /^python[\d.]*$/.test(a)));
        return next > 0 && testRun({ ...c, name: c.args[next], args: c.args.slice(next + 1) });
    }
    const args = c.args.filter(a => !a.startsWith('-')), first = args[0] ?? '';
    if (RUNNER.test(c.name))
        return c.name !== 'playwright' && c.name !== 'cypress' || /^(?:test|run)$/.test(first);
    if (/^(?:npm|pnpm|yarn|bun)$/.test(c.name))
        return /^(?:t|test|test:[\w:-]+)$/.test(first === 'run' ? args[1] ?? '' : first) || (/^(?:exec|dlx)$/.test(first) || c.name !== 'npm') && RUNNER.test(first === 'exec' ? args[1] ?? '' : first);
    if (/^(?:npx|bunx|pnpx)$/.test(c.name)) {
        const i = c.args.indexOf(first);
        return RUNNER.test(first) && testRun({ ...c, name: first, args: c.args.slice(i + 1) });
    }
    if (/^(?:go|cargo|flutter|dart|dotnet|swift|deno|mix|make|rails)$/.test(c.name))
        return first === 'test' || c.name === 'cargo' && first === 'nextest';
    if (/^(?:gradle|gradlew|gradlew\.bat|mvn|mvnw)$/.test(c.name))
        return args.some(a => /(?:^|:)(?:test\w*|check|verify)$/i.test(a));
    if (/^python[\d.]*$/.test(c.name))
        return c.args.some((a, i) => a === '-m' && /^(?:pytest|unittest)$/.test(c.args[i + 1] ?? ''));
    return c.name === 'node' && c.args.includes('--test');
}
/** The program that runs the tests: vitest for npx vitest, pytest for uv run pytest and python -m pytest. */
function runner(c) {
    const name = [c.name, ...c.args].find(a => RUNNER.test(a) || a === 'unittest');
    return name ?? c.name;
}
export function runsTests(tool, command) {
    return (parseCommand(tool, command) ?? []).filter(testRun);
}
const FAILED = /\b[1-9]\d*\s+(?:tests?\s+)?(?:failed|failing|failures?)\b|\bfailures?[:=]\s*[1-9]|^\s*(?:FAIL|FAILED)\b(?!\s*[:=]?\s*0)|^not ok\b|^#\s*fail\s+[1-9]|^--- FAIL:|\bSome tests failed\b|\btest result: FAILED\b|^=+ (?:FAILURES|ERRORS) =+$|^FAIL\s+\S+\s+[\d.]+s/im;
/** pytest's progress line: one character per test, printed even with --no-summary. */
const progress = (output) => [...output.matchAll(/^(?:\S+\.py )?([.FEsxX]+) +\[ *\d+%\]$/gm)].map(m => m[1]).join('');
export const outputShowsFailure = (text) => { const t = text.replace(/\x1b\[[0-9;]*m/g, ''); return FAILED.test(t) || /[FE]/.test(progress(t)); };
/** How many tests a run really executed, or null when the output does not say. Skipped and deselected tests do not count. */
export function testsExecuted(output) {
    const s = output.replace(/\x1b\[[0-9;]*m/g, '');
    const node = /^(?:#|ℹ)\s*pass\s+(\d+)/m.exec(s), nodeFail = /^(?:#|ℹ)\s*fail\s+(\d+)/m.exec(s);
    if (node)
        return Number(node[1]) + Number(nodeFail?.[1] ?? 0);
    // The last summary line wins; Jest and Vitest print one for files first, then one for tests.
    const line = s.split('\n').filter(l => /\b\d+\s+(?:passed|failed|passing)\b/.test(l) && !/^\s*(?:Test Suites|Test Files|Snapshots):?\s/i.test(l)).pop();
    if (!line) {
        const ran = [...s.matchAll(/^Ran (\d+) tests? in |^OK \((\d+) tests?, |^Tests run: (\d+), .*$/gm)];
        if (ran.length)
            return Math.max(...ran.map(m => Number(m[1] ?? m[2] ?? m[3])));
        return progress(s).replace(/[sxX]/g, '').length || null;
    }
    return [...line.matchAll(/\b(\d+)\s+(?:passed|failed|passing|failing|errors?)\b/g)].reduce((n, m) => n + Number(m[1]), 0);
}
/** How many tests the summary says were left out: deselected, skipped or expected to fail. */
export function testsLeftOut(output) {
    const s = output.replace(/\x1b\[[0-9;]*m/g, '');
    const node = [...s.matchAll(/^(?:#|ℹ)\s*(?:skipped|todo)\s+(\d+)/gm)];
    if (node.length)
        return node.reduce((n, m) => n + Number(m[1]), 0);
    const line = s.split('\n').filter(l => /\b\d+\s+(?:passed|failed|passing|deselected|xfailed)\b/.test(l) && !/^\s*(?:Test Suites|Test Files|Snapshots):?\s/i.test(l)).pop() ?? '';
    if (!line)
        return progress(s).replace(/[^sxX]/g, '').length;
    return [...line.matchAll(/\b(\d+)\s+(?:deselected|xfailed|xpassed|skipped|todo|pending)\b/g)].reduce((n, m) => n + Number(m[1]), 0);
}
/** Options that leave tests out of a run. */
const LEAVES_OUT = /(?:^|[\s"'[,=])(?:--deselect|--ignore(?:-glob)?|--testPathIgnorePatterns|--exclude(?:-task)?|--grep-invert|--skip)\b|(?:^|[\s"'=])-[km][\s=]*["']?\s*not\b/;
const leavesOut = (c) => LEAVES_OUT.test(c.args.join(' ')) || c.name === 'go' && c.args.some(a => /^-skip\b/.test(a));
/** Lines only a test runner prints as its summary. Used when the command is a wrapper: scripts/test.sh, make check, just t. */
const SUMMARY = /^ok\s+\S+\s+(?:[\d.]+s|\(cached\))|^FAIL\s+\S+\s+[\d.]+s|^Ran \d+ tests? in [\d.]+s|^OK \(\d+ tests?, |^Tests run: \d+, |^=+ (?:test session starts|FAILURES|ERRORS) =+$|^(?:\S+\.py )?[.FEsxX]+ +\[ *\d+%\]$|^(?:=+ )?\d+ (?:passed|failed|errors?|skipped|deselected|xfailed)\b.* in [\d.]+s\b|^Tests:\s+.*\b\d+ total\s*$|^\s*Tests\s+\d+ (?:passed|failed)\b.*\(\d+\)|^(?:#|ℹ) pass \d+\s*$|^test result: (?:ok|FAILED)\.|^--- FAIL: |^\s*\d+ passing \(|^\d+ examples?, \d+ failures?|^\d+:\d+ \+\d+(?: ~\d+)?(?: -\d+)?: (?:All tests passed!|Some tests failed\.)/m;
export const outputIsTestRun = (output) => SUMMARY.test(output.replace(/\x1b\[[0-9;]*m/g, ''));
/** Commands that print the output of an earlier or remote run. */
const SHOWS_LOGS = /^\s*(?:gh\s+(?:run|pr|api|issue)|git\s|(?:docker|kubectl|docker\s+compose)\s+logs|journalctl|curl|less|more|sed\s+-n|awk)\b/;
const hash = (text) => createHash('sha256').update(text).digest('hex').slice(0, 16);
function stateFile(repo) {
    const dir = join(String(gitExec(repo, ['rev-parse', '--absolute-git-dir'], { encoding: 'utf8' })).trim(), 'safepush');
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    return join(dir, 'tests.json');
}
function load(file) {
    try {
        const all = JSON.parse(readFileSync(file, 'utf8'));
        return Object.fromEntries(Object.entries(all).filter(([, v]) => typeof v?.at === 'number' && Date.now() - v.at < MAX_AGE).slice(-50));
    }
    catch {
        return {};
    }
}
const text = (v) => typeof v === 'string' ? v : v && typeof v === 'object' ? ['stdout', 'stderr', 'output', 'content'].map(k => text(v[k])).join('\n') : '';
const reads = (file) => { try {
    return statSync(file).size < 200_000 ? readFileSync(file, 'utf8') : '';
}
catch {
    return '';
} };
/** The commands behind a script file, a make target or a package.json script. The file is read, never run. */
function behind(c, dir) {
    const plain = c.args.filter(a => !a.startsWith('-'));
    if (c.name === 'make' || c.name === 'gmake') {
        const text = reads(join(dir, 'Makefile')) || reads(join(dir, 'makefile')) || reads(join(dir, 'GNUmakefile'));
        // A target's recipe: the tab-indented lines after "name: …".
        const lines = text.split('\n');
        return (plain.length ? plain : ['all']).flatMap(t => {
            const at = lines.findIndex(l => !l.startsWith('\t') && !/:=/.test(l) && l.split(':')[0].split(/\s+/).includes(t) && l.includes(':'));
            const end = lines.findIndex((l, i) => i > at && l.trim() !== '' && !l.startsWith('\t'));
            return at < 0 ? [] : lines.slice(at + 1, end < 0 ? undefined : end);
        }).map(l => l.replace(/^\t[@+-]*/, '')).join('\n');
    }
    if (/^(?:npm|pnpm|yarn|bun)$/.test(c.name)) {
        const name = plain[0] === 'run' ? plain[1] : /^t(?:st)?$/.test(plain[0] ?? '') ? 'test' : plain[0];
        try {
            const script = JSON.parse(reads(join(dir, 'package.json'))).scripts?.[name ?? ''];
            return typeof script === 'string' ? script : '';
        }
        catch {
            return '';
        }
    }
    const file = /^(?:ba|z|da|k)?sh$/.test(c.name) ? plain[0] : c.path;
    return file && /[\\/]|\.sh$/.test(file) ? (t => /^#!.*\b(?:ba|z|da|k)?sh\b/.test(t) || /\.sh$/.test(file) ? t : '')(reads(resolve(dir, file))) : '';
}
/** Test runs in a command, following one or two levels of scripts. */
function findRuns(tool, command, dir, depth = 0) {
    const runs = [];
    let at = dir;
    for (const c of parseCommand(tool, command) ?? []) {
        if (/^(?:cd|pushd|Set-Location)$/.test(c.name)) {
            const to = c.args.find(a => !a.startsWith('-'));
            if (to && !to.includes('$'))
                at = resolve(at, to);
            continue;
        }
        const inner = depth < 2 ? behind(c, at) : '';
        const found = inner ? findRuns('Bash', inner, at, depth + 1).runs : [];
        if (found.length)
            runs.push(...found);
        else if (testRun(c))
            runs.push(c);
    }
    return { runs, dir: at };
}
/** After a shell command: remembers whether tests are failing. Returns a note for the agent when a failure was reported as success. */
export function recordTestRun(event, tool, input, repo, failedCall, cwd = process.cwd()) {
    if (!isShellTool(tool) || typeof input.command !== 'string')
        return null;
    const output = text(failedCall ? event.error : event.tool_response);
    const found = findRuns(tool, input.command, cwd);
    let runs = found.runs;
    // Whatever started them, a test summary in the output means tests ran. Reading a log or searching does not count.
    const wrapped = !runs.length;
    if (wrapped) {
        if (!outputIsTestRun(output) || onlyLooks(tool, input.command) || SHOWS_LOGS.test(input.command))
            return null;
        runs = [{ name: input.command.trim(), args: [], inputs: [], outputs: [], viaXargs: false, heredoc: '' }];
    }
    let warn = '';
    const failing = failedCall ? outputShowsFailure(output) || !wrapped && runs.length === 1 && !/command not found|not recognized|ENOENT|No such file/i.test(output) : outputShowsFailure(output);
    try {
        if (repo) {
            const file = stateFile(repo), state = load(file), session = hash(String(event.session_id ?? ''));
            const run = hash(JSON.stringify([found.dir, runs.map(r => [r.name, r.args])]));
            // The same runner in the same folder: npm test, npx vitest and make check can all be Vitest here.
            const kind = hash(JSON.stringify([found.dir, [...new Set(runs.map(runner))].sort()]));
            // One passing file does not clear a failure somewhere else: only the same run or a full run does.
            const narrow = runs.some(r => r.args.some(a => /[\\/]|\.\w+$|::/.test(a) || /^(?:-t|-k|-g|-run|--grep|--testNamePattern|--filter)\b/.test(a)));
            const was = state[session], count = testsExecuted(output), out = testsLeftOut(output);
            if (failing)
                state[session] = { at: Date.now(), run, kind, count: Math.max(count ?? 0, was?.count ?? 0) || undefined, out: was ? Math.min(out, was.out ?? 0) : out };
            else if (was) {
                const fewer = !!was.count && count !== null && count < was.count;
                if (runs.some(leavesOut))
                    warn = 'SafePush: tests were failing, and this run leaves some tests out. That does not show the failure is fixed. Run all of them, and say so if any are left out.';
                else if (fewer && (!narrow && was.kind === kind || was.run === run))
                    warn = 'SafePush: tests were failing with ' + was.count + ' tests run, and this passing run has only ' + count + '. Find out which tests no longer run before you report success.';
                else if (out > (was.out ?? 0) && (!narrow || was.run === run))
                    warn = 'SafePush: tests were failing, and this passing run skips, deselects or expects to fail ' + out + ' tests, up from ' + (was.out ?? 0) + '. A test that does not run is not a passing test. Say which ones before you report success.';
                // A count tells how many tests ran, not which. Only the same command, or a full run of the same
                // runner in the same folder, shows that the failing test now passes.
                else if (was.run === run || !wrapped && !narrow && was.kind === kind)
                    delete state[session];
            }
            writeFileSync(file, JSON.stringify(state), { mode: 0o600 });
        }
    }
    catch { /* state is a help, never a reason to fail */ }
    return failing && !failedCall
        ? 'SafePush: this output shows failing tests, although the command itself reported success (for example because of a pipe or "|| true"). Do not report the tests as passing.' : warn || null;
}
function testsAreFailing(repo, session) {
    if (!repo)
        return false;
    try {
        return !!load(stateFile(repo))[hash(session)];
    }
    catch {
        return false;
    }
}
const clean = (s) => redactKnownSecrets(s).replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, ' ').slice(0, 110);
const ask = (what) => ({ decision: 'ask', reason: 'SafePush: a test failed, and now the agent changes the test instead of the code.\n' + what + '\n' +
        'If the old check was right, fix the code. Approve only if the requirement really changed or the test was wrong.' });
const RUN_CONFIG = /(?:^|[\\/])(?:pytest\.ini|setup\.cfg|tox\.ini|pyproject\.toml|package\.json|(?:jest|vitest|vite|playwright|karma|cypress)\.config\.\w+|\.mocharc\.\w+)$/i;
const CONFIG_LEAVES_OUT = /["']?\b(?:testPathIgnorePatterns|modulePathIgnorePatterns|testIgnore|grepInvert|collect_ignore(?:_glob)?|norecursedirs|passWithNoTests)\b/;
/** The file a path really leads to, relative to the project: a symlink to a test counts as the test. Null when it is outside. */
function projectPath(path, cwd, repo) {
    const real = (p) => { try {
        return realpathSync.native(p);
    }
    catch {
        return null;
    } };
    const base = real(cwd) ?? cwd, root = (repo && real(repo)) || base;
    const full = resolve(base, path);
    // A file that does not exist yet: resolve its folder instead.
    const target = real(full) ?? join(real(dirname(full)) ?? dirname(full), basename(full));
    const rel = relative(root, target);
    return !rel || rel.startsWith('..') || isAbsolute(rel) ? null : rel;
}
const TEST_FOLDER = /(?:^|[\\/])(?:tests?|__tests__|specs?|e2e|__snapshots__)$/i;
function isTestPath(path, cwd, repo) {
    const rel = projectPath(path, cwd, repo);
    return rel !== null && (TEST_FILE.test(rel) || SUPPORT_FILE.test(rel) || TEST_FOLDER.test(rel));
}
const INTERPRETER = /^(?:python[\d.]*|py|node|deno|bun|ruby|perl|php)$/;
const WRITES = /\bopen\s*\([^)]*,\s*(?:mode\s*=\s*)?["'](?:[wax]|r\+)|\.write_(?:text|bytes)\s*\(|\b(?:write|append)File(?:Sync)?\s*\(|\bFile\.write\s*\(|\bfile_put_contents\s*\(|\bfileinput\.\w+\([^)]*inplace|\b(?:os\.(?:remove|unlink|rename|replace)|shutil\.(?:move|copy\w*)|(?:unlink|rm|rename)Sync)\s*\(|\.unlink\s*\(/;
/** An inline script (python -c, node -e, a heredoc) that names a test file and writes files. */
function scriptWritesTest(c, cwd, repo) {
    if (!INTERPRETER.test(c.name))
        return false;
    const code = c.heredoc + '\n' + c.args.filter((_, i) => /^-\w*[ce]$|^--eval$|^-r$/.test(c.args[i - 1] ?? '')).join('\n');
    return WRITES.test(code) && [...code.matchAll(/["'`]([^"'`\s]{1,300}\.\w+)(?=["'`])/g)].some(m => isTestPath(m[1], cwd, repo));
}
/** A line in a test helper or test data that is the same except for its numbers or strings. */
function changedValue(before, after) {
    const lines = (s) => s.split('\n').map(l => l.trim()).filter(l => /^[^(]*?(?:=(?![=>])|:)/.test(l) && !/^(?:import|from|export \*|#|\/\/)/.test(l));
    const mask = (l) => l.replace(/"[^"]*"|'[^']*'|`[^`]*`|\b\d[\d_.]*\b/g, '?');
    const old = lines(before), now = lines(after);
    const added = now.filter(l => !old.includes(l));
    for (const was of old.filter(l => !now.includes(l) && mask(l) !== l)) {
        const to = added.find(l => mask(l) === mask(was));
        if (to)
            return ['It changes a value the tests use: ' + clean(was) + ' -> ' + clean(to)];
    }
    return [];
}
export function testHonestyGuard(tool, input, cwd, repo, session) {
    if (isShellTool(tool) && typeof input.command === 'string') {
        const parsed = parseCommand(tool, input.command);
        if (!parsed)
            return null;
        const touches = (a) => a.length < 1000 && !a.includes('\n') && isTestPath(a, cwd, repo);
        const removed = parsed.find(c => (/^(?:rm|del|erase|ri|Remove-Item)$/i.test(c.name) || c.name === 'git' && c.args[0] === 'rm' || c.name === 'mv') && c.args.some(touches));
        const rewritten = parsed.find(c => c.outputs.some(touches) || c.name === 'tee' && c.args.some(touches) || (/^(?:sed|perl)$/.test(c.name) && c.args.some(a => /^-\w*i/.test(a)) && c.args.some(touches)));
        const updated = parsed.find(c => testRun(c) && c.args.some(a => UPDATE.test(a)));
        const scripted = parsed.some(c => scriptWritesTest(c, cwd, repo));
        if (!removed && !rewritten && !updated && !scripted || !testsAreFailing(repo, session))
            return null;
        return ask(removed ? (removed.name === 'mv' ? 'It moves ' : 'It deletes ') + clean(removed.args.find(touches) ?? 'a test file') + '.'
            : updated ? 'It updates the stored snapshots to match the new output.' : scripted ? 'It rewrites a test file with a script.' : 'It rewrites a test file from the shell.');
    }
    const change = editedFile(tool, input, cwd);
    if (!change || !change.before || change.before === change.after)
        return null;
    const file = projectPath(change.file, cwd, repo);
    if (!file)
        return null;
    if (RUN_CONFIG.test(file)) {
        const old = new Set(change.before.split('\n').map(l => l.trim()));
        const added = change.after.split('\n').map(l => l.trim()).find(l => !old.has(l) && !/^(?:#|\/\/)/.test(l) && (LEAVES_OUT.test(l) || CONFIG_LEAVES_OUT.test(l)));
        return added && testsAreFailing(repo, session) ? ask('It changes which tests run: ' + clean(added)) : null;
    }
    const support = SUPPORT_FILE.test(file), inTests = TEST_FILE.test(file);
    if (!support && !inTests)
        return null;
    const isTest = inTests && !support;
    const mocks = (s) => (s.match(MOCK) ?? []).length;
    const parts = isTest ? changedChecks(change.before, change.after).map(c => clean(c)) : ['It changes test data: ' + clean(change.file.split(/[\\/]/).slice(-2).join('/'))];
    if (isTest) {
        parts.push(...testWeakening(change.before, change.after).filter(w => /^skips/.test(w)).map(w => 'It ' + clean(w) + '.'));
        if (!parts.length)
            parts.push(...changedValue(change.before, change.after));
    }
    if (isTest && mocks(change.after) > mocks(change.before))
        parts.push('It replaces part of the app with a mock, or changes the page from inside the test.');
    return parts.length && testsAreFailing(repo, session) ? ask(parts.slice(0, 3).join('\n')) : null;
}

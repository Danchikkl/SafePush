#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync, openSync, closeSync, appendFileSync, fstatSync, lstatSync, realpathSync, constants } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { preCommit } from './precommit.mjs';
import { doctor } from './doctor.mjs';
import { gitExec, gitRoot } from './git.mjs';
import { envIgnoreMissing, redactKnownSecrets } from './rules.mjs';
import { scan } from './scanner.mjs';
import { routeClaudeHook } from './hook-router.mjs';
import { reviewChangeSet, testsWorthALook } from './downgrade-guard.mjs';
import { toSarif } from './sarif.mjs';
import { DEFAULT_HISTORY, MAX_HISTORY, disclosureDraft, isRemoteSpec, parseRepoSpec, scanRemote } from './remote-scan.mjs';
const VERSION = '0.2.0';
const USAGE = [
    'SafePush v' + VERSION + ' — security guardrails for AI-built apps',
    '',
    'Usage:',
    '  safepush scan [path] [--staged] [--strict] [--json]',
    '  safepush scan github:owner/repo [--history=N] [--json | --disclosure]',
    '  safepush doctor [path] [--json]',
    '  safepush init [path] [--hook]',
    '  safepush explain <rule-id>',
    '  safepush hook claude        (reads a Claude Code PreToolUse event on stdin)',
    '  safepush --help',
    '',
    'Commands:',
    '  scan       Scan local files without uploading contents',
    '  doctor     Inspect Git hook setup and test the scanner in a temporary repo',
    '  init       Add .env ignore rules; optionally install a pre-commit hook',
    '  explain    Show recovery guidance',
    '  hook       Opt-in Claude Code hook adapter; see docs/claude-code-hooks.md',
    '',
    'Options:',
    '  --staged   Scan exact file contents in the Git index',
    '  --strict   Exit 1 for medium findings too',
    '  --json     Structured report without secret values',
    '  --hook     With init: install a hook without replacing one',
    '',
    'GitHub repositories (the only command that uses the network):',
    '  github:owner/repo or https://github.com/owner/repo is cloned read-only to a',
    '  temporary folder; nothing from it is checked out or run. Current code and the',
    '  last ' + DEFAULT_HISTORY + ' commits are scanned. The repository\'s own suppressions are ignored.',
    '  --history=N   Commits of history to scan (0-' + MAX_HISTORY + ')',
    '  --disclosure  Print a private report draft for the owner (no secret values)',
    '  --high-only   List only high-confidence findings',
    '  --regressions Replay history: list commits that weakened security',
    '',
    'Local branches:',
    '  safepush scan --diff=main   Changes since main that weaken security (removed',
    '                              RLS, webhook checks, TLS off, skipped tests…)',
    '  --all         Also list medium findings in tests, docs and examples',
].join('\n');
const explain = {
    KNOWN_SECRET: 'Possible exposed token. Never test someone else\'s credentials. If yours: revoke/rotate it, replace usages, and inspect Git history. Deleting one line is not enough.',
    GENERIC_SECRET_ASSIGNMENT: 'A sensitive variable appears to contain a long literal. Verify locally and, if real, revoke and move it to server-side configuration. Heuristics can be wrong.',
    TRACKED_ENV_FILE: 'A .env file is in the Git index. First, if its credentials were pushed or otherwise exposed, revoke/rotate them at the provider and update dependent services. Then add appropriate .gitignore rules and run git rm --cached -- path/to/.env to stop tracking without deleting your local file. Commit that removal. Ignoring a file never untracks it, and deleting it now does not erase old Git commits. Review history separately and seek help before rewriting shared history.',
    CLIENT_EXPOSED_SECRET_NAME: 'NEXT_PUBLIC_, VITE_, and REACT_APP_ can expose values in browser builds. Public identifiers may be fine, but server secrets must stay server-side.',
    ENV_GITIGNORE_MISSING: 'Ignore .env and .env.* except intentional templates. Run safepush init. This will not untrack files already committed.',
};
function sanitize(text) {
    return redactKnownSecrets(text).replace(/[\x00-\x1f\x7f-\x9f]/g, '?');
}
function summarize(result) {
    console.log('SafePush v' + VERSION + '  ·  ' + result.mode + '  ·  ' + result.filesScanned + ' file(s) scanned');
    if (result.frameworks.length)
        console.log('Framework: ' + result.frameworks.join(', '));
    if (result.skippedLargeOrBinary)
        console.log('Skipped ' + result.skippedLargeOrBinary + ' oversized/binary file(s) (not scanned).');
    if (!result.findings.length) {
        console.log('No issues found by current rules. This is NOT a full security audit.');
        return;
    }
    console.log(result.findings.length + ' finding(s):\n');
    for (const f of result.findings) {
        const where = sanitize(f.file + (f.line ? ':' + f.line : ''));
        console.log('[' + f.severity.toUpperCase() + '] ' + f.rule + ' — ' + where);
        console.log('  ' + f.title);
        console.log('  Priority: ' + (f.priority ?? 'review') + ' (triage hint, not an exploitability score)');
        if (f.evidence)
            console.log('  Evidence: ' + f.evidence.summary);
        if (f.verify)
            console.log('  Verify: ' + f.verify);
        console.log('  Why: ' + f.why);
        console.log('  Fix: ' + f.fix + '\n');
    }
    console.log('SafePush never prints matched credential values. Rotate any real leaked credentials.');
}
function addIgnoreRules(root) {
    const path = join(root, '.gitignore');
    if (existsSync(path) && !lstatSync(path).isFile()) {
        throw new Error('Refusing to modify a non-regular or symlinked .gitignore file.');
    }
    const flags = constants.O_RDWR | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0);
    const fd = openSync(path, flags, 0o644);
    try {
        const info = fstatSync(fd);
        if (!info.isFile() || info.size > 2_000_000) {
            throw new Error('Refusing to modify a non-regular or oversized .gitignore file.');
        }
        const old = readFileSync(fd, 'utf8');
        if (!envIgnoreMissing(old)) {
            console.log('.gitignore: existing env ignore patterns detected; unchanged.');
            return;
        }
        const lines = '\n# SafePush: keep real environment files out of Git\n.env\n.env.*\n!.env.example\n!.env.sample\n!.env.template\n!.env.*.example\n!.env.*.sample\n!.env.*.template\n';
        appendFileSync(fd, (old && !old.endsWith('\n') ? '\n' : '') + lines, 'utf8');
    }
    finally {
        closeSync(fd);
    }
    console.log('.gitignore: added common env ignore patterns (review before committing).');
}
function hookLocation(root) {
    const repoRoot = gitRoot(root);
    if (!repoRoot)
        throw new Error('Cannot install Git hook outside a Git repository.');
    const configured = String(gitExec(repoRoot, ['config', '--get', '--default', '', 'core.hooksPath'], { encoding: 'utf8' })).trim();
    if (configured)
        throw new Error('Custom core.hooksPath detected. Install the hook manually.');
    const gitDir = realpathSync(String(gitExec(repoRoot, ['rev-parse', '--path-format=absolute', '--git-common-dir'], { encoding: 'utf8' })).trim());
    const hookDir = join(gitDir, 'hooks');
    if (existsSync(hookDir) && (lstatSync(hookDir).isSymbolicLink() || !lstatSync(hookDir).isDirectory())) {
        throw new Error('Refusing to write into a symlinked/non-directory Git hooks path.');
    }
    return join(hookDir, 'pre-commit');
}
function addHook(path) {
    if (existsSync(path)) {
        console.log('Existing pre-commit hook found. Not modified. Add "./node_modules/.bin/safepush scan --staged" manually.');
        return;
    }
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, preCommit, { mode: 0o755, flag: 'wx' });
    chmodSync(path, 0o755);
    console.log('Git pre-commit hook installed; did not replace an existing hook.');
}
const MAX_HOOK_INPUT = 16 * 1024 * 1024;
function runClaudeHook() {
    // This opt-in security hook blocks if its input cannot be checked.
    // Claude Code treats exit code 2 as a blocking hook error.
    const raw = readFileSync(0);
    if (raw.length > MAX_HOOK_INPUT) {
        console.error('SafePush hook blocked: input too large; not checked.');
        return 2;
    }
    let event;
    try {
        event = JSON.parse(raw.toString('utf8'));
    }
    catch {
        console.error('SafePush hook blocked: invalid JSON input; not checked.');
        return 2;
    }
    const out = routeClaudeHook(event);
    if (out)
        process.stdout.write(out + '\n');
    return 0;
}
function summarizeRemote(r, opts) {
    console.log('SafePush v' + VERSION + '  ·  github.com/' + r.repo.owner + '/' + r.repo.repo + ' @ ' + r.repo.head.slice(0, 7) +
        '  ·  ' + r.filesScanned + ' file(s), ' + r.commitsScanned + ' commit(s) scanned' + (r.historyComplete ? ' (full history)' : ''));
    if (r.skipped)
        console.log('Skipped ' + r.skipped + ' oversized/binary file(s) or commit(s) (not scanned).');
    if (!r.findings.length) {
        console.log('No issues found by current rules. This is NOT a full security audit.');
        return;
    }
    const high = r.findings.filter(f => f.severity === 'high');
    // HIGH is always listed. MEDIUM in tests/docs/examples is summarised unless --all.
    const shown = r.findings.filter(f => f.severity === 'high' || (!opts.highOnly && (opts.all || !f.likelyExample)));
    const folded = opts.highOnly ? [] : r.findings.filter(f => f.severity !== 'high' && f.likelyExample && !opts.all);
    const hiddenMedium = opts.highOnly ? r.findings.length - high.length : 0;
    console.log(high.length + ' high, ' + (r.findings.length - high.length) + ' medium finding(s)' +
        (folded.length ? ' (' + folded.length + ' medium in tests/docs/examples, summarised below)' : '') + ':\n');
    for (const f of shown) {
        console.log('[' + f.severity.toUpperCase() + '] ' + f.rule + ' — ' + sanitize(f.file + (f.line ? ':' + f.line : '')) +
            (f.inHead ? '' : '  (history only, commit ' + f.commit.slice(0, 7) + ')') + (f.likelyExample ? '  (test/docs/example)' : ''));
        console.log('  ' + f.title);
        console.log('  ' + sanitize(f.url));
        if (!f.inHead)
            console.log('  Removed from the current code, but anyone can still read it in Git history.');
        console.log('  Fix: ' + f.fix + '\n');
    }
    if (folded.length) {
        const byRule = new Map();
        for (const f of folded)
            byRule.set(f.rule, (byRule.get(f.rule) ?? 0) + 1);
        console.log('Likely examples (medium, in tests/docs/examples): ' + [...byRule].map(([rule, n]) => rule + ' ×' + n).join(', ') + '. Use --all to list them.\n');
    }
    if (hiddenMedium)
        console.log(hiddenMedium + ' medium finding(s) hidden by --high-only.\n');
    console.log('SafePush never prints matched credential values and never tests them. Do not use credentials you find.');
}
function printRegressions(list, commits) {
    console.log('\nCommits that weakened security (' + list.length + ' change(s) in the last ' + commits + ' commit(s)):\n');
    if (!list.length) {
        console.log('  None found by current rules.');
        return;
    }
    for (const r of list) {
        console.log('- ' + r.date + '  ' + r.commit.slice(0, 7) + (r.agent ? '  [' + r.agent + ']' : '') + '  ' + sanitize(r.file));
        for (const c of r.changes)
            console.log('    ' + c);
        if (r.url)
            console.log('    ' + sanitize(r.url));
    }
    console.log('\nThe SafePush Claude Code hook asks before an agent makes changes like these.');
}
function runDiff(root, base, json) {
    if (!/^[\w./@{}~^-]+$/.test(base) || base.startsWith('-')) {
        console.error('Invalid --diff base.');
        return 2;
    }
    const repo = gitRoot(root);
    if (!repo) {
        console.error('--diff needs a Git repository.');
        return 2;
    }
    const names = String(gitExec(repo, ['diff', '--name-status', '--no-renames', '-z', base, '--'])).split('\0').filter(Boolean);
    const set = [];
    for (let i = 0; i + 1 < names.length; i += 2) {
        const [status, file] = [names[i], names[i + 1]];
        if (status !== 'M' && status !== 'A')
            continue;
        let before = '', after = '';
        try {
            if (status === 'M')
                before = String(gitExec(repo, ['show', base + ':' + file]));
        }
        catch {
            continue;
        }
        try {
            after = readFileSync(join(repo, file), 'utf8');
        }
        catch {
            continue;
        }
        if (before.length > 1_000_000 || after.length > 1_000_000 || after.includes('\0'))
            continue;
        set.push({ path: file, before, after });
    }
    const list = reviewChangeSet(set);
    const look = testsWorthALook(set);
    if (json)
        console.log(JSON.stringify({ base, regressions: list.map(r => ({ file: sanitize(r.file), changes: r.changes })), worthALook: look.map(r => ({ file: sanitize(r.file), changes: r.changes })) }, null, 2));
    else {
        console.log('SafePush v' + VERSION + '  ·  changes since ' + base + ' that weaken security: ' + list.length);
        for (const r of list) {
            console.log('- ' + sanitize(r.file));
            for (const c of r.changes)
                console.log('    ' + c);
        }
        if (!list.length)
            console.log('None found by current rules.');
        if (look.length) {
            console.log('\nWorth a look (not counted as a regression): tests changed together with the code they test.');
            for (const r of look) {
                console.log('- ' + sanitize(r.file));
                for (const c of r.changes)
                    console.log('    ' + c);
            }
        }
    }
    return list.length ? 1 : 0;
}
function runRemote(spec, flags) {
    const ref = parseRepoSpec(spec);
    if (!ref) {
        console.error('Not a GitHub repository: ' + sanitize(spec));
        console.error('Use one of:\n  safepush scan github:owner/repo\n  safepush scan https://github.com/owner/repo');
        return 2;
    }
    if (flags.includes('--staged')) {
        console.error('--staged applies to local repositories only.');
        return 2;
    }
    const historyFlag = flags.find(f => f.startsWith('--history='));
    const history = historyFlag ? Number(historyFlag.slice('--history='.length)) : DEFAULT_HISTORY;
    if (!Number.isInteger(history) || history < 0 || history > MAX_HISTORY) {
        console.error('--history must be 0-' + MAX_HISTORY + '.');
        return 2;
    }
    const result = scanRemote(ref, history, { regressions: flags.includes('--regressions') });
    if (flags.includes('--disclosure')) {
        const draft = disclosureDraft(result);
        if (!draft.included) {
            console.log('Nothing high-confidence to report, so no draft was written.' + (draft.omitted ? ' ' + draft.omitted + ' lower-confidence finding(s): run without --disclosure to review them.' : ''));
            return 0;
        }
        console.log(draft.text.split('\n').map(sanitize).join('\n'));
        console.error('\n' + draft.included + ' high-confidence finding(s) in the draft' + (draft.omitted ? ', ' + draft.omitted + ' lower-confidence finding(s) left out: check them yourself before mentioning them' : '') + '.');
        console.error('Send it privately: the repository\'s Security tab > Report a vulnerability, or the contact in its SECURITY.md. Never in a public issue.');
        return draft.included ? 1 : 0;
    }
    if (flags.includes('--json'))
        console.log(JSON.stringify({ ...result, findings: result.findings.map(f => ({ ...f, file: sanitize(f.file) })) }, null, 2));
    else {
        summarizeRemote(result, { all: flags.includes('--all'), highOnly: flags.includes('--high-only') });
        if (result.regressions)
            printRegressions(result.regressions, result.commitsScanned);
    }
    return result.findings.some(f => f.severity === 'high' || flags.includes('--strict')) ? 1 : 0;
}
function main(args) {
    const [command = '--help', ...rest] = args;
    if (command === '--help' || command === '-h' || command === 'help') {
        console.log(USAGE);
        return 0;
    }
    if (command === '--version' || command === '-v') {
        console.log(VERSION);
        return 0;
    }
    if (command === 'doctor') {
        const paths = rest.filter(x => x !== '--json');
        if (paths.length > 1 || paths.some(x => x.startsWith('-'))) {
            console.error('Usage: safepush doctor [path] [--json]');
            return 2;
        }
        return doctor(resolve(paths[0] ?? process.cwd()), rest.includes('--json'), VERSION);
    }
    if (command === 'explain') {
        const rule = rest[0]?.toUpperCase();
        if (!rule || !explain[rule]) {
            console.error('Unknown rule. Choices: ' + Object.keys(explain).join(', '));
            return 2;
        }
        console.log(rule + '\n\n' + explain[rule]);
        return 0;
    }
    if (command === 'hook') {
        if (rest.length !== 1 || rest[0] !== 'claude') {
            console.error('Usage: safepush hook claude');
            return 2;
        }
        return runClaudeHook();
    }
    if (command !== 'scan' && command !== 'init') {
        console.error('Unknown command: ' + command + '\n\n' + USAGE);
        return 2;
    }
    const knownFlags = new Set(command === 'scan' ? ['--staged', '--strict', '--json', '--sarif', '--disclosure', '--all', '--high-only', '--regressions'] : ['--hook']);
    const unknown = rest.filter(x => x.startsWith('--') && !knownFlags.has(x) && !(command === 'scan' && (x.startsWith('--history=') || x.startsWith('--diff='))));
    if (unknown.length) {
        console.error('Unknown option: ' + unknown.join(', '));
        return 2;
    }
    const paths = rest.filter(x => !x.startsWith('--'));
    if (paths.length > 1) {
        console.error('Provide at most one path.');
        return 2;
    }
    if (command === 'scan' && paths[0] && isRemoteSpec(paths[0]))
        return runRemote(paths[0], rest);
    const diffFlag = rest.find(x => x.startsWith('--diff='));
    if (command === 'scan' && diffFlag)
        return runDiff(resolve(paths[0] ?? '.'), diffFlag.slice('--diff='.length), rest.includes('--json'));
    if (rest.includes('--regressions')) {
        console.error('--regressions applies to GitHub repositories; use --diff=<base> locally.');
        return 2;
    }
    if (rest.includes('--disclosure') || rest.some(x => x.startsWith('--history='))) {
        console.error('--history and --disclosure apply to GitHub repositories only.');
        return 2;
    }
    const root = resolve(paths[0] ?? process.cwd());
    if (!existsSync(root)) {
        console.error('Path not found: ' + sanitize(root));
        return 2;
    }
    if (command === 'init') {
        const hookPath = rest.includes('--hook') ? hookLocation(root) : null;
        addIgnoreRules(root);
        if (hookPath)
            addHook(hookPath);
        console.log('Next: safepush scan .  (No credential data is transmitted.)');
        return 0;
    }
    const result = scan({ root, staged: rest.includes('--staged') });
    if (rest.includes('--sarif')) {
        console.log(JSON.stringify(toSarif({ ...result, findings: result.findings.map(f => ({ ...f, file: sanitize(f.file) })) }, VERSION), null, 2));
    }
    else if (rest.includes('--json')) {
        const { root: _localRoot, ...publicResult } = result;
        console.log(JSON.stringify({ ...publicResult, findings: result.findings.map(f => ({ ...f, file: sanitize(f.file) })) }, null, 2));
    }
    else
        summarize(result);
    return result.findings.some((f) => f.severity === 'high' || rest.includes('--strict')) ? 1 : 0;
}
try {
    process.exitCode = main(process.argv.slice(2));
}
catch (error) {
    console.error('SafePush error: ' + sanitize(error instanceof Error ? error.message : String(error)));
    process.exitCode = 2;
}

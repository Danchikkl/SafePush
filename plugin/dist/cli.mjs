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
import { explainRule, ruleIds } from './explain.mjs';
import { bold, clean, counts, cyan, dim, header, plural, red, renderFindings, yellow } from './render.mjs';
import { DEFAULT_HISTORY, MAX_HISTORY, isRemoteSpec, parseRepoSpec } from './remote-spec.mjs';
const VERSION = '0.2.6';
const USAGE = [
    'SafePush ' + VERSION + ' — stops AI coding agents from making your app less secure',
    '',
    'Check a project',
    '  safepush scan                     Current folder: leaked keys, open database rules',
    '  safepush scan --staged            Only what you are about to commit',
    '  safepush scan --diff=main         Changes on your branch that weaken security',
    '  safepush scan github:owner/repo   A public repo and its recent history (read-only)',
    '',
    'Set up',
    '  safepush init [--hook]            Ignore .env files; add a pre-commit check',
    '  safepush doctor                   Check that the pre-commit check works',
    '',
    'Understand a result',
    '  safepush explain <RULE>           What a rule means and how to fix it',
    '',
    'Options for scan',
    '  --verbose           Why each finding matters and how to verify it',
    '  --strict            Also fail on findings marked CHECK',
    '  --json, --sarif     Machine-readable output, never with secret values',
    '',
    'Options for GitHub repositories',
    '  --regressions       List past commits that weakened security',
    '  --history=N         Commits of history to read, 0-' + MAX_HISTORY + ' (default ' + DEFAULT_HISTORY + ')',
    '  --high-only, --all  Fewer or more findings',
    '  --disclosure        Private report draft for the owner',
    '',
    'Exit codes: 0 nothing serious, 1 problems found, 2 error.',
    'Claude Code plugin, MCP and CI: https://github.com/Danchikkl/SafePush',
].join('\n');
const sentence = (text) => text.charAt(0).toUpperCase() + text.slice(1);
function sanitize(text) {
    return redactKnownSecrets(text).replace(/[\x00-\x1f\x7f-\x9f]/g, '?');
}
function summarize(result, verbose) {
    console.log(header(VERSION, plural(result.filesScanned, result.mode === 'staged' ? 'staged file' : 'file') + ' scanned', ...(result.frameworks.length ? [result.frameworks.join(', ')] : [])));
    if (result.skippedLargeOrBinary)
        console.log(dim(plural(result.skippedLargeOrBinary, 'large or binary file') + ' not scanned.'));
    if (!result.findings.length) {
        console.log(clean());
        return;
    }
    console.log('\n' + renderFindings(result.findings, f => sanitize(f.file + (f.line ? ':' + f.line : '')), verbose) + '\n');
    console.log(counts(result.findings) + dim(' · values are never shown' + (verbose ? '' : ' · --verbose for details')));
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
    console.log(header(VERSION, 'github.com/' + r.repo.owner + '/' + r.repo.repo + ' @ ' + r.repo.head.slice(0, 7), plural(r.filesScanned, 'file') + ', ' + plural(r.commitsScanned, 'commit') + ' scanned' + (r.historyComplete ? ' (full history)' : '')));
    if (r.skipped)
        console.log(dim(plural(r.skipped, 'large or binary item') + ' not scanned.'));
    if (!r.findings.length) {
        console.log(clean());
        return;
    }
    // HIGH is always listed. The rest in tests/docs/examples is summarised unless --all.
    const shown = r.findings.filter(f => f.severity === 'high' || (!opts.highOnly && (opts.all || !f.likelyExample)));
    const hidden = r.findings.length - shown.length;
    if (shown.length)
        console.log('\n' + renderFindings(shown, f => {
            const g = f;
            return sanitize(g.file + (g.line ? ':' + g.line : '')) + (g.inHead ? '' : '  (only in history, commit ' + g.commit.slice(0, 7) + ', still readable)') +
                (g.likelyExample ? '  (test/docs/example)' : '') + '\n      ' + sanitize(g.url);
        }, opts.verbose) + '\n');
    if (hidden)
        console.log(dim(plural(hidden, 'lower-priority finding') + ' hidden' + (opts.highOnly ? ' by --high-only.' : ' in tests, docs and examples. --all lists them.')));
    console.log(counts(r.findings) + dim(' · values are never shown or tested. Never use a key you find.'));
}
function printRegressions(list, commits) {
    console.log('\n' + bold('Commits that weakened security') + dim('  ·  ' + plural(list.length, 'change') + ' in the last ' + plural(commits, 'commit')) + '\n');
    if (!list.length) {
        console.log('  None found.');
        return;
    }
    for (const r of list) {
        console.log(red('✖ ') + sentence(r.changes.join('; ')));
        console.log('    ' + cyan(sanitize(r.file)) + dim('  ' + r.date + '  ' + r.commit.slice(0, 7) + (r.agent ? '  by ' + r.agent : '')));
        if (r.url)
            console.log('    ' + dim(sanitize(r.url)));
    }
    console.log('\nThe SafePush Claude Code plugin asks before an agent makes changes like these.');
}
/** The ref to compare with, or null. Suggests the branch that does exist. */
function refExists(repo, ref) {
    try {
        gitExec(repo, ['rev-parse', '--verify', '--quiet', ref + '^{commit}']);
        return true;
    }
    catch {
        return false;
    }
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
    if (!refExists(repo, base)) {
        const other = ['main', 'master', 'develop', 'origin/main', 'origin/master'].find(b => b !== base && refExists(repo, b));
        console.error('There is no branch or commit called "' + sanitize(base) + '" here.' + (other ? ' Try: safepush scan --diff=' + other : ''));
        return 2;
    }
    // Compare with the point where this branch started, so newer commits on the base are not read as removals here.
    let start = base;
    try {
        start = String(gitExec(repo, ['merge-base', base, 'HEAD'])).trim() || base;
    }
    catch { /* unrelated histories */ }
    const names = String(gitExec(repo, ['diff', '--name-status', '--no-renames', '-z', start, '--'])).split('\0').filter(Boolean);
    // New files that are not in Git yet are exactly what an agent has just written.
    for (const file of String(gitExec(repo, ['ls-files', '--others', '--exclude-standard', '-z'])).split('\0').filter(Boolean))
        names.push('A', file);
    const set = [];
    for (let i = 0; i + 1 < names.length; i += 2) {
        const [status, file] = [names[i], names[i + 1]];
        if (status !== 'M' && status !== 'A')
            continue;
        let before = '', after = '';
        try {
            if (status === 'M')
                before = String(gitExec(repo, ['show', start + ':' + file]));
        }
        catch {
            continue;
        }
        try {
            const info = lstatSync(join(repo, file));
            if (!info.isFile() || info.size > 1_000_000)
                continue;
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
        console.log(header(VERSION, plural(set.length, 'changed file') + ' since ' + base));
        if (list.length)
            console.log('');
        for (const r of list) {
            console.log(red('✖ ') + bold(sentence(r.changes.join('; '))));
            console.log('    ' + cyan(sanitize(r.file)));
        }
        if (list.length)
            console.log('\n' + red(bold(plural(list.length, 'file') + ' to review before you merge')) + dim(' · keep these changes only if you meant them'));
        else
            console.log(clean().replace('No problems found.', 'Nothing here weakens security.'));
        if (look.length) {
            console.log('\n' + yellow('▲ Worth a look: ') + 'tests changed together with the code they test');
            for (const r of look) {
                console.log('    ' + cyan(sanitize(r.file)));
                for (const c of r.changes)
                    console.log('      ' + c);
            }
        }
    }
    return list.length ? 1 : 0;
}
async function runRemote(spec, flags) {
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
    // The only code that uses the network. Loaded on demand, and left out of the Claude Code plugin.
    const remote = await import('./remote-scan.mjs').catch((error) => {
        if (error.code === 'ERR_MODULE_NOT_FOUND')
            return null;
        throw error;
    });
    if (!remote) {
        console.error('This copy of SafePush works offline only. To scan a GitHub repository, run:\n  npx -y @danchikkl/safepush scan github:' + ref.owner + '/' + ref.repo);
        return 2;
    }
    const { disclosureDraft, scanRemote } = remote;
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
        summarizeRemote(result, { all: flags.includes('--all'), highOnly: flags.includes('--high-only'), verbose: flags.includes('--verbose') });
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
        const text = rule ? explainRule(rule) : null;
        if (!text) {
            console.error((rule ? 'Unknown rule: ' + sanitize(rule) + '\n' : '') + 'Usage: safepush explain <RULE>\n\nRules:\n  ' + ruleIds.join('\n  '));
            return 2;
        }
        console.log(bold(rule) + '\n\n' + text);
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
        console.error('Unknown command: ' + sanitize(command) + '. Run safepush --help to see all commands.');
        return 2;
    }
    const knownFlags = new Set(command === 'scan' ? ['--staged', '--strict', '--json', '--sarif', '--disclosure', '--all', '--high-only', '--regressions', '--verbose'] : ['--hook']);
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
        summarize(result, rest.includes('--verbose'));
    return result.findings.some((f) => f.severity === 'high' || rest.includes('--strict')) ? 1 : 0;
}
try {
    process.exitCode = await main(process.argv.slice(2));
}
catch (error) {
    console.error('SafePush: ' + sanitize(error instanceof Error ? error.message : String(error)));
    process.exitCode = 2;
}

import { accessSync, constants, lstatSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { gitExec, gitRoot } from './git.mjs';
import { preCommit } from './precommit.mjs';
function executable(path) {
    try {
        if (!statSync(path).isFile())
            return false;
        accessSync(path, constants.X_OK);
        return true;
    }
    catch {
        return false;
    }
}
function inspectHook(root) {
    const git = (...args) => String(gitExec(root, args, { encoding: 'utf8' })).trimEnd();
    if (git('config', '--get', '--default', '', 'core.hooksPath'))
        return 'custom';
    const path = resolve(root, git('rev-parse', '--git-path', 'hooks/pre-commit'));
    try {
        const info = lstatSync(path);
        if (!info.isFile() || info.size !== Buffer.byteLength(preCommit))
            return 'custom';
        if (readFileSync(path, 'utf8') !== preCommit)
            return 'custom';
        return executable(path) ? 'installed' : 'disabled';
    }
    catch (e) {
        if (e.code === 'ENOENT')
            return 'missing';
        return 'unreadable';
    }
}
// Never run the project's hook or its node_modules. Test this CLI in a clean index.
function probe() {
    const cwd = mkdtempSync(join(tmpdir(), 'safepush-probe-'));
    try {
        const env = {
            PATH: process.env.PATH, SystemRoot: process.env.SystemRoot,
            HOME: cwd, USERPROFILE: cwd, GIT_CONFIG_NOSYSTEM: '1',
            GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null'
        };
        const opts = { cwd, env, timeout: 10000, windowsHide: true };
        const git = (...args) => execFileSync('git', args, { ...opts, stdio: 'ignore' });
        git('init', '--quiet', '--template=');
        const cli = fileURLToPath(new URL('./cli.mjs', import.meta.url));
        function check(value, expected) {
            writeFileSync(join(cwd, 'probe.txt'), value);
            git('add', '--', 'probe.txt');
            const p = spawnSync(process.execPath, [cli, 'scan', '--staged', '--json'], { ...opts, encoding: 'utf8' });
            if (p.status !== expected)
                return false;
            const report = JSON.parse(p.stdout);
            if (report.filesScanned !== 1 || report.mode !== 'staged')
                return false;
            return expected === 0 ? report.findings.length === 0 :
                report.findings.some((f) => f.rule === 'KNOWN_SECRET' && f.severity === 'high');
        }
        return check('ordinary text', 0) && check('AKIA' + 'DEMO'.repeat(4), 1);
    }
    finally {
        rmSync(cwd, { recursive: true, force: true });
    }
}
export function doctor(path, json, version) {
    const root = gitRoot(path);
    let hook = 'unknown';
    let scanner = 'not_run';
    if (root) {
        try {
            hook = inspectHook(root);
            scanner = probe() ? 'passed' : 'failed';
        }
        catch {
            scanner = 'error';
        }
    }
    const localCli = !root ? 'unknown' : executable(join(root, 'node_modules', '.bin', 'safepush')) ? 'present' : 'missing';
    const code = !root || scanner !== 'passed' || hook === 'unreadable' ? 2 :
        hook === 'installed' && localCli === 'present' ? 0 : 1;
    const next = [];
    if (!root)
        next.push('Run inside a Git working tree with Git available.');
    if (hook === 'missing')
        next.push('Run safepush init --hook in the repository root to opt in.');
    if (hook === 'custom')
        next.push('Review your custom hook or hooks path manually.');
    if (hook === 'disabled' || hook === 'unreadable')
        next.push('Review pre-commit file permissions.');
    if (localCli === 'missing')
        next.push('Install SafePush as a local dev dependency in the repository root.');
    if (root && scanner !== 'passed')
        next.push('Check Git, temporary directory access and your SafePush installation.');
    const status = ['configured', 'attention', 'inconclusive'][code];
    const report = { version, status, hook, localCli, scanner, hookExecution: 'not_tested', next };
    if (json) {
        console.log(JSON.stringify(report));
        return code;
    }
    const mark = (ok) => ok ? '✔ ' : '✖ ';
    console.log([
        'SafePush ' + version + ' · ' + (code === 0 ? 'pre-commit check is ready' : code === 1 ? 'pre-commit check is not set up yet' : 'could not check'),
        mark(scanner === 'passed') + 'Scanner: ' + (scanner === 'passed' ? 'catches a test key' : scanner.replace('_', ' ')),
        mark(hook === 'installed') + 'Git pre-commit hook: ' + hook,
        mark(localCli === 'present') + 'SafePush in this project: ' + localCli,
        ...(next.length ? ['', 'Next:', ...next.map(n => '  ' + n)] : []),
        '', 'This checks the Git hook only. For the Claude Code plugin, type /hooks inside Claude Code.',
    ].join('\n'));
    return code;
}

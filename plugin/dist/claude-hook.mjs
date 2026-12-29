/**
 * Opt-in adapter for Claude Code PreToolUse hooks.
 *
 * Nothing in SafePush registers this hook automatically. A user must add it to their own
 * Claude Code settings (see docs/claude-code-hooks.md). It reads one hook event as JSON and
 * returns a permission decision. It never edits files, never prints matched values and makes
 * no network requests.
 *
 * Decisions:
 * - deny: a high-severity credential would be written to a non-env file, a commit would
 *   include high-severity findings, or the agent tries to skip Git hooks.
 * - ask:  a medium/heuristic finding, a credential-looking value in a shell command, an env
 *   file that Git would not ignore, or a scan that could not complete.
 * - null: no opinion; Claude Code continues with its normal permission flow.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { basename, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { gitExec, gitRoot } from './git.mjs';
import { isEnvFile, isEnvTemplate, redactKnownSecrets, scanContent } from './rules.mjs';
import { scan } from './scanner.mjs';
import { reviewChangeSet } from './downgrade-guard.mjs';
import { isShellTool, namesSecretFile, parseCommand, readsItsArguments, readsSecretFile } from './shell.mjs';
const MAX_LISTED = 5;
const NO_VALUES = 'SafePush never shows matched values; do not repeat them in chat either.';
function isRecord(v) {
    return typeof v === 'object' && v !== null && !Array.isArray(v);
}
function str(v) {
    return typeof v === 'string' ? v : null;
}
function clean(text) {
    return redactKnownSecrets(text).replace(/[\x00-\x1f\x7f-\x9f]/g, '?');
}
function displayPath(cwd, file) {
    const abs = resolve(cwd, file);
    const rel = relative(cwd, abs);
    const inside = rel && rel !== '..' && !rel.startsWith('..' + sep) && !isAbsolute(rel);
    return clean((inside ? rel : abs).replaceAll('\\', '/'));
}
function isSensitiveReadPath(cwd, file) {
    const abs = resolve(cwd, file);
    if (isSensitiveName(abs) || /^\/proc\/[^/]+\/environ$/.test(abs))
        return true;
    // A link with an innocent name that leads to a secret file.
    try {
        return isSensitiveName(realpathSync(abs));
    }
    catch {
        return false;
    }
}
function isSensitiveName(path) {
    // Windows and macOS open .env as .ENV too.
    const abs = path.toLowerCase();
    if (isEnvFile(abs))
        return !isEnvTemplate(abs);
    const name = basename(abs);
    return /^(?:\.credentials\.json|id_(?:rsa|ed25519|ecdsa|dsa)|\.npmrc|\.netrc|\.pypirc|credentials(?:\.json)?|secrets\.json|application_default_credentials\.json)$/.test(name)
        || /\.(?:pem|key|p12|pfx)$/i.test(name);
}
function checkSensitiveRead(tool, cwd, input) {
    if (tool === 'Read') {
        const file = str(input.file_path) ?? str(input.notebook_path);
        if (file && isSensitiveReadPath(cwd, file)) {
            return { decision: 'deny', reason: 'SafePush blocked direct reading of a likely secret file (' + displayPath(cwd, file) + '). ' +
                    'Do not expose secret values to the agent; use a narrowly scoped tool or secret broker that returns only the required result.' };
        }
    }
    if (tool === 'Grep') {
        const file = str(input.path);
        const glob = str(input.glob);
        if ((file && isSensitiveReadPath(cwd, file)) || (glob && namesSecretFile(glob))) {
            return { decision: 'deny', reason: 'SafePush blocked a search that directly targets a likely secret file. Search source code or a redacted copy instead; do not expose secret values to the agent.' };
        }
    }
    return null;
}
/** A symbolic link among the files a command reads that leads to a secret file. */
function linkToSecret(cwd, c) {
    return [...c.inputs, ...(readsItsArguments(c) ? c.args : [])].some(a => {
        if (a.startsWith('-') || a.length > 400 || /[$*?\n]/.test(a))
            return false;
        try {
            const full = resolve(cwd, a);
            return lstatSync(full).isSymbolicLink() && isSensitiveReadPath(cwd, a);
        }
        catch {
            return false;
        }
    });
}
/**
 * `grep -rn KEY .` prints lines of .env. Searching a project is everyday work, so this counts only
 * when the pattern really matches a line with a value in an .env file of the searched folder.
 */
function searchPrintsEnv(cwd, c) {
    const flags = c.args.filter(a => a.startsWith('-')), short = flags.filter(a => /^-\w+$/.test(a)).join('');
    const recursive = /^(?:e?grep|fgrep)$/.test(c.name) ? /[rR]/.test(short) || flags.includes('--recursive') : c.name === 'rg' && (/^-?.*(?:uu|\.)/.test(short) || flags.some(a => /^--(?:hidden|no-ignore)/.test(a)));
    if (!recursive || /[lLcq]/.test(short) || flags.some(a => /^--(?:files-with|count|quiet|include|glob|type)|^--exclude=.*env/.test(a)) || /g/.test(c.name === 'rg' ? short : ''))
        return false;
    const plain = c.args.filter((a, i) => !a.startsWith('-') && !/^-[ABCmtTe]$/.test(c.args[i - 1] ?? ''));
    const e = c.args.findIndex(a => a === '-e' || a === '--regexp'), pattern = e >= 0 ? c.args[e + 1] : plain[0];
    if (!pattern || pattern.length > 200)
        return false;
    let re;
    try {
        re = new RegExp(pattern.replace(/\\([|(){}+?])/g, '$1'), /i/.test(short) ? 'i' : '');
    }
    catch {
        return false;
    }
    const folders = (e >= 0 ? plain : plain.slice(1));
    return (folders.length ? folders : ['.']).slice(0, 20).some(d => {
        try {
            const dir = resolve(cwd, d);
            return readdirSync(dir).filter(n => isEnvFile(n) && !isEnvTemplate(n)).some(n => readFileSync(join(dir, n), 'utf8').slice(0, 200_000).split(/\r?\n/).some(l => /^\s*(?:export\s+)?\w+\s*=\s*\S/.test(l) && re.test(l.slice(0, 500))));
        }
        catch {
            return false;
        }
    });
}
function checkSensitiveShellRead(tool, command, cwd) {
    const parsed = parseCommand(tool, command);
    // Unparsable text gets the stricter check: any reading tool plus any secret file name.
    const risky = parsed ? parsed.some(c => readsSecretFile(c, parsed) || linkToSecret(cwd, c))
        : command.split(/[\s"';|&<>()]+/).some(namesSecretFile) && /\b(?:cat|less|more|head|tail|sed|awk|e?grep|rg|cut|strings|base64|xxd|od|source|cp|mv|tar|zip|python[\d.]*|node|perl|ruby|php|jq|yq|gc|type|Get-Content|Select-String|Copy-Item)\b/i.test(command);
    if (!risky) {
        if (parsed?.some(c => searchPrintsEnv(cwd, c)))
            return { decision: 'ask', reason: 'SafePush: this search would print lines of an .env file, with their values. Add --exclude=".env*", or search only the source folders.' };
        if (parsed?.some((c, i) => /^(?:ba|z|da|k)?sh$/.test(c.name) && !c.args.length && !c.heredoc && !c.inputs.length && /^(?:base64|xxd|openssl)$/.test(parsed[i - 1]?.name ?? '')))
            return { decision: 'ask', reason: 'SafePush: this runs a decoded, unreadable command. Decode it first and look at what it does.' };
        if (parsed?.some(c => c.name === 'git' && c.args.includes('add') && c.args.some(a => /^(?:-\w*f\w*|--force)$/.test(a)) && c.args.some(namesSecretFile)))
            return { decision: 'ask', reason: 'SafePush: this adds a secret file to Git although .gitignore excludes it. Once pushed, its values must be treated as leaked.' };
        return null;
    }
    return { decision: 'deny', reason: 'SafePush blocked a shell command that may read or copy a secret file. Use an approved secret broker or a tool that returns only the required operation result. This check is textual and cannot detect indirect reads through arbitrary scripts.' };
}
function list(findings, withLines) {
    const lines = findings.slice(0, MAX_LISTED).map(f => '- ' + f.title + (withLines && f.line ? ' (line ' + f.line + ')' : '') + ' [' + f.rule + ']');
    if (findings.length > MAX_LISTED)
        lines.push('- …and ' + (findings.length - MAX_LISTED) + ' more');
    return lines.join('\n');
}
/** Text the tool is about to write, or null for tools SafePush does not inspect. */
function proposedText(tool, input) {
    const file = str(input.file_path) ?? str(input.notebook_path);
    if (!file)
        return null;
    if (tool === 'Write') {
        const text = str(input.content);
        return text === null ? null : { file, text, partial: false };
    }
    if (tool === 'Edit') {
        const text = str(input.new_string);
        return text === null ? null : { file, text, partial: true };
    }
    if (tool === 'MultiEdit' && Array.isArray(input.edits)) {
        const parts = input.edits.map(e => isRecord(e) ? str(e.new_string) : null);
        if (parts.some(p => p === null))
            return null;
        return { file, text: parts.join('\n'), partial: true };
    }
    if (tool === 'NotebookEdit') {
        const text = str(input.new_source);
        return text === null ? null : { file, text, partial: true };
    }
    return null;
}
/** true = ignored, false = would be committable, null = not a Git repository. */
function gitIgnores(cwd, absFile) {
    const root = gitRoot(cwd);
    if (!root)
        return null;
    try {
        gitExec(root, ['check-ignore', '-q', '--', absFile]);
        return true;
    }
    catch (error) {
        // Exit status 1 means "not ignored"; anything else is an unexpected Git failure.
        if (isRecord(error) && error.status === 1)
            return false;
        throw error;
    }
}
function checkWrite(cwd, file, text, partial) {
    const abs = resolve(cwd, file);
    const shown = displayPath(cwd, file);
    const findings = scanContent(shown, text);
    if (isEnvFile(abs) && !isEnvTemplate(abs)) {
        // A real .env file is the right home for secrets, provided Git will ignore it.
        const ignored = gitIgnores(cwd, abs);
        if (ignored === false) {
            return { decision: 'ask', reason: 'SafePush: ' + shown + ' is an environment file that Git would NOT ignore, so its values could be committed. ' +
                    'Add .env and .env.* to .gitignore first (`safepush init`), or confirm this file is meant to be tracked.' };
        }
        const exposed = findings.filter(f => f.rule === 'CLIENT_EXPOSED_SECRET_NAME');
        if (exposed.length) {
            return { decision: 'ask', reason: 'SafePush: ' + shown + ' defines a browser-public variable (NEXT_PUBLIC_/VITE_/REACT_APP_) with a sensitive-looking name. ' +
                    'Such values are bundled into client code. If it is a server secret, drop the public prefix and use it only in server code.\n' +
                    list(exposed, !partial) };
        }
        return null;
    }
    if (!findings.length)
        return null;
    const high = findings.filter(f => f.severity === 'high');
    const where = partial ? 'in the proposed edit to ' + shown : 'in ' + shown;
    const advice = 'Do not hardcode credentials. Read the value from a server-side environment variable (for example process.env.NAME), ' +
        'put a placeholder in .env.example, and ask the user to place the real value in their ignored .env file. ' + NO_VALUES;
    if (high.length) {
        return { decision: 'deny', reason: 'SafePush blocked this write: likely credential ' + where + '.\n' + list(high, !partial) + '\n' + advice };
    }
    return { decision: 'ask', reason: 'SafePush: possible credential or risky public variable ' + where + ' (heuristic, may be a false positive).\n' +
            list(findings, !partial) + '\n' + advice };
}
/** Staged files compared with HEAD, judged as one change set. Errors mean "nothing found": the secret scan above already ran. */
function stagedWeakening(dir) {
    try {
        const root = gitRoot(dir);
        if (!root)
            return [];
        const names = String(gitExec(root, ['diff', '--cached', '--name-status', '--no-renames', '-z'], { encoding: 'utf8' })).split('\0').filter(Boolean);
        const set = [];
        for (let i = 0; i + 1 < names.length && set.length < 200; i += 2) {
            const [status, file] = [names[i], names[i + 1]];
            if (status !== 'M' && status !== 'A')
                continue;
            const before = status === 'M' ? String(gitExec(root, ['show', 'HEAD:' + file], { encoding: 'utf8' })) : '';
            const after = String(gitExec(root, ['show', ':' + file], { encoding: 'utf8' }));
            if (before.length > 1_000_000 || after.length > 1_000_000 || after.includes('\0'))
                continue;
            set.push({ path: file, before, after });
        }
        return reviewChangeSet(set);
    }
    catch {
        return [];
    }
}
/** git commit --no-verify, -n, -anm, HUSKY=0 git commit, git -c core.hooksPath=… commit. A message that mentions them does not count. */
function skipsHooks(tool, command) {
    const parsed = parseCommand(tool, command);
    if (!parsed)
        return /\bgit\b[^\n]*\bcommit\b[^\n]*\s(?:--no-verify|-n)\b/.test(command);
    const commits = parsed.filter(c => c.name === 'git' && c.args.some((a, i) => a === 'commit' && c.args.slice(0, i).every((x, k) => x.startsWith('-') || /^-[Cc]$/.test(c.args[k - 1] ?? ''))));
    if (!commits.length)
        return false;
    if (/(?:^|[;&|\n]\s*|\benv\s+|\bexport\s+)(?:HUSKY=0|HUSKY_SKIP_HOOKS=1|LEFTHOOK=(?:0|false)|PRE_COMMIT_ALLOW_NO_CONFIG=1)\b/.test(command))
        return true;
    return commits.some(c => {
        const at = c.args.indexOf('commit');
        if (c.args.slice(0, at).some(a => /^core\.hooksPath=/i.test(a)))
            return true;
        return c.args.slice(at + 1).some((a, i, rest) => !/^(?:-\w*[mFCct]|--(?:message|file|author|date|template))$/.test(rest[i - 1] ?? '') && (a === '--no-verify' || /^-[aspvqeioz]*n/.test(a)));
    });
}
const commitPattern = /\bgit(?:\.exe)?\b["']?((?:\s+-(?:C|c)\s+\S+)*)\s+commit\b([^\n]*)/;
function checkShell(tool, cwd, command) {
    const sensitiveRead = checkSensitiveShellRead(tool, command, cwd);
    if (sensitiveRead)
        return sensitiveRead;
    if (skipsHooks(tool, command))
        return { decision: 'deny', reason: 'SafePush: this commits without the project\'s Git hooks, including secret checks (--no-verify, -n, HUSKY=0 or core.hooksPath). ' +
                'Commit normally. If a hook is failing, show the user the hook output and let them decide.' };
    for (const segment of command.split(/&&|\|\||[;|\n]/)) {
        const match = commitPattern.exec(segment);
        if (!match)
            continue;
        const args = ' ' + match[2] + ' ';
        const dirFlag = /-C\s+(\S+)/.exec(match[1]);
        const dir = resolve(cwd, dirFlag ? dirFlag[1].replace(/^['"]|['"]$/g, '') : '.');
        // `git commit -a` also commits modified tracked files that are not staged yet.
        const includesWorktree = /\s(?:--all|-[A-Za-z]*a[A-Za-z]*)\s/.test(args);
        let findings;
        try {
            if (!gitRoot(dir))
                continue;
            findings = scan({ root: dir, staged: !includesWorktree }).findings;
        }
        catch {
            return { decision: 'ask', reason: 'SafePush could not complete its pre-commit scan (for example, an oversized or binary staged file). ' +
                    'Treat this as unchecked, not clean. Run `safepush scan --staged` locally before committing.' };
        }
        const high = findings.filter(f => f.severity === 'high');
        if (!high.length && !includesWorktree) {
            const weaker = stagedWeakening(dir);
            if (weaker.length)
                return { decision: 'ask', reason: 'SafePush: the staged changes make things weaker:\n' + weaker.map(r => '- ' + clean(r.file) + ': ' + r.changes.join('; ')).join('\n') + '\n' +
                        'Agents sometimes change a test or remove a check to make an error go away. Commit only if this is intended; otherwise fix the code and keep the test.' };
        }
        if (high.length) {
            const files = high.map(f => ({ ...f, title: f.title + ' — ' + clean(f.file) + (f.line ? ':' + f.line : '') }));
            return { decision: 'deny', reason: 'SafePush blocked this commit: ' + high.length + ' high-severity finding(s) in ' + (includesWorktree ? 'files that `-a` would commit' : 'the staged changes') + '.\n' +
                    list(files, false) + '\n' +
                    'Remove the credential from code (use environment variables), unstage tracked .env files with `git rm --cached -- <file>`, then retry. ' +
                    'If a real credential was already committed or pushed earlier, tell the user it must be rotated. ' + NO_VALUES };
        }
    }
    const inCommand = scanContent('command', command).filter(f => f.rule === 'KNOWN_SECRET');
    if (inCommand.length) {
        return { decision: 'ask', reason: 'SafePush: this shell command contains a value that looks like a credential (' + inCommand[0].title.replace(/^Possible /, '') + '). ' +
                'Commands end up in shell history, logs and transcripts. Prefer reading the value from an environment variable. ' + NO_VALUES };
    }
    return null;
}
export function evaluateClaudeHook(event, fallbackCwd = process.cwd()) {
    if (!isRecord(event) || event.hook_event_name !== 'PreToolUse')
        return null;
    const tool = str(event.tool_name);
    const input = event.tool_input;
    if (!tool || !isRecord(input))
        return null;
    const cwdValue = str(event.cwd);
    const cwd = cwdValue && isAbsolute(cwdValue) ? cwdValue : fallbackCwd;
    if (isShellTool(tool)) {
        const command = str(input.command);
        return command ? checkShell(tool, cwd, command) : null;
    }
    const sensitiveRead = checkSensitiveRead(tool, cwd, input);
    if (sensitiveRead)
        return sensitiveRead;
    const proposed = proposedText(tool, input);
    return proposed ? checkWrite(cwd, proposed.file, proposed.text, proposed.partial) : null;
}
export function hookOutput(decision) {
    if (!decision)
        return '';
    return JSON.stringify({
        hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            permissionDecision: decision.decision,
            permissionDecisionReason: decision.reason,
        },
    });
}

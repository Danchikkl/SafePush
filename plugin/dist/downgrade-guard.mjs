/**
 * Security-downgrade guard (Claude Code PreToolUse on Write / Edit / MultiEdit).
 *
 * Asks before an agent edit makes an app less safe, the moment it happens:
 *   - removes a protection that was there (RLS enable, Stripe signature check, JWT verify,
 *     CSRF, rate limiting, helmet)
 *   - adds a weakening (RLS disable, write policy using (true), open Firebase rules, TLS
 *     verification off, CORS * with credentials, csrf_exempt, JWT "none", security lint off)
 *   - skips or narrows tests in a test file (.skip, xit, .only, pytest skip), the classic way
 *     to make a failing security test "pass"
 * Compares the text before and after the edit, so existing code never triggers it. Textual and
 * deterministic: a reason to look, not a verdict. Never blocks; it asks.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { weakensAppAccess } from './app-access.mjs';
import { editedFile } from './edit.mjs';
import { isShellTool, parseCommand } from './shell.mjs';
import { dropsTables, opensAccess } from './sql-access.mjs';
import { TEST_FILE, reviewTests, testWeakening } from './test-tamper.mjs';
const isRecord = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const PROTECTIONS = [
    [/enable\s+row\s+level\s+security/i, 'Row Level Security'],
    [/construct_?event(?:Async)?|verifyHeader|verify_header|ConstructEvent/i, 'Stripe webhook signature verification'],
    [/\bjwt\.verify\s*\(|\bjwtVerify\s*\(|\bjwt\.decode\([^)]*verify_signature['"]?\s*:\s*True/i, 'JWT signature verification'],
    [/\bcsrf\w*\s*\(|\bcsrfProtection\b|CsrfViewMiddleware|protect_from_forgery/i, 'CSRF protection'],
    [/\brateLimit\s*\(|\brate_limit\s*\(|\bfrom\s+['\"]express-rate-limit['\"]|require\(\s*['\"]express-rate-limit['\"]\s*\)|@limiter\.limit|\bThrottle\w*\s*\(/i, 'rate limiting'],
    [/\bhelmet\s*\(/, 'security headers (helmet)'],
    [/\brequest\.auth\s*!=\s*null|\bauth\.uid\s*(?:==|===)|\bauth\.uid\(\)\s*=/, 'an ownership/authentication check'],
];
const WEAKENINGS = [
    [/disable\s+row\s+level\s+security/i, 'disables Row Level Security'],
    [/\ballow\s+[a-z,\s]*\b(?:write|create|update|delete)\b[a-z,\s]*(?::\s*if\s+true)?\s*;/, 'opens Firebase rules for writing'],
    [/"\.write"\s*:\s*(?:true|"true")/, 'opens a Realtime Database path for writing'],
    [/\brejectUnauthorized\s*:\s*(?:false\b|0\b|!1\b|!true\b)|\bNODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['"]?0\b|\bverify\s*=\s*False\b|\bInsecureSkipVerify\s*:\s*true\b/, 'turns off TLS certificate verification'],
    [/@csrf_exempt\b|skip_forgery_protection|skip_before_action\s+:verify_authenticity_token/, 'turns off CSRF protection'],
    [/\balgorithms\s*[=:]\s*\[\s*['"]none['"]|['"]verify_signature['"]\s*:\s*False/i, 'accepts unsigned JWTs'],
    [/eslint-disable(?:-next-line|-line)?\s+[\w/,\s-]*security|#\s*nosec\b|@SuppressWarnings\(["']?security/i, 'silences a security lint rule'],
    [/\bcreate\s+policy\b[^;]*(?:user_metadata|raw_user_meta_data)/i, 'adds a policy that trusts user_metadata, which every user can edit'],
    [/security_invoker\s*=\s*(?:false|off)\b/i, 'makes a view bypass Row Level Security'],
    [/^\s*verify_jwt\s*=\s*false\b/m, 'turns off JWT checks for a Supabase Edge Function'],
];
const MAX_BYTES = 1_000_000;
function textOf(input) {
    if (typeof input.new_string === 'string' && typeof input.old_string === 'string') {
        return { before: input.old_string, after: input.new_string };
    }
    if (Array.isArray(input.edits)) {
        const edits = input.edits.filter(isRecord);
        return { before: edits.map(e => String(e.old_string ?? '')).join('\n'), after: edits.map(e => String(e.new_string ?? '')).join('\n') };
    }
    return null;
}
/** Files of one change set (a commit, a branch, staged changes): test files are judged knowing
 * whether code changed too, so "test updated to match the new output" is caught. */
export function reviewChangeSet(files) {
    const tables = tablesWithRls(files.filter(f => /\.sql$/i.test(f.path)).map(f => f.after));
    return files.map(f => ({ file: f.path, changes: [...new Set([...detectDowngrade(f.path, f.before, f.after), ...detectOpened(f.path, f.before, f.after, tables)])] })).filter(r => r.changes.length);
}
/** Test changes worth a look but not a regression: expectations changed together with the code they test. */
export function testsWorthALook(files) {
    const codeChanged = files.some(f => !TEST_FILE.test(f.path) && !NOT_APP_CODE.test(f.path.replace(/\\/g, '/')));
    if (!codeChanged)
        return [];
    return files.filter(f => TEST_FILE.test(f.path)).map(f => ({ file: f.path, changes: reviewTests(f.before, f.after, true).review })).filter(r => r.changes.length);
}
/**
 * What an edit of one file weakens, as short phrases ("removes Row Level Security", …).
 * Pure: shared by the hook, `scan --diff` and the GitHub history replay.
 */
// Prose, plans, lockfiles and vendored code describe or ship other people's code, not the app's.
const NOT_APP_CODE = /\.(?:md|mdx|txt|rst|adoc|lock)$|(?:^|\/)(?:package(?:-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?)$|(?:^|\/)(?:docs?|vendor|third_party|node_modules|site-packages|\.lovable|\.agents?|\.claude|\.cursor|skills)\//i;
/** Drops whole-line comments so that a removed comment mentioning a protection is not a removal. */
function code(text) {
    return text.split('\n').filter(l => !/^\s*(?:\/\/|#(?!\s*nosec)|--|\*|\/\*)/.test(l)).join('\n');
}
const CREATE_TABLE = /\bcreate\s+table\b/i;
/** A policy's own name is prose: "Enable read access for all users" is not a FOR ALL policy. */
function blankPolicyNames(text) {
    return text.replace(/(\bcreate\s+policy\s+)"[^"]*"/gi, '$1"_"');
}
/** Access opened by whole-file text: SQL statements that are new, and routes that lost their check. */
export function detectOpened(file, before, after, rls) {
    const path = file.replace(/\\/g, '/');
    if (NOT_APP_CODE.test(path) || TEST_FILE.test(path))
        return [];
    if (!/\.sql$/i.test(path))
        return weakensAppAccess(path, before, after);
    const was = new Set(opensAccess(before, rls));
    return opensAccess(after, rls).filter(x => !was.has(x));
}
export function detectDowngrade(file, rawBefore, rawAfter) {
    if (NOT_APP_CODE.test(file.replace(/\\/g, '/')))
        return [];
    // Test files quote insecure SQL and code on purpose, so only weaker tests count there.
    if (TEST_FILE.test(file))
        return testWeakening(rawBefore, rawAfter);
    const sql = (t) => /\.sql$/i.test(file) ? t.replace(/\/\*[\s\S]*?\*\//g, ' ') : t;
    const before = blankPolicyNames(code(sql(rawBefore))), after = blankPolicyNames(code(sql(rawAfter)));
    const removed = PROTECTIONS.filter(([re]) => re.test(before) && !re.test(after))
        // The table went away with its RLS line (a migration moved or squashed): nothing is left unprotected here.
        .filter(([, label]) => !(label === 'Row Level Security' && CREATE_TABLE.test(before) && !CREATE_TABLE.test(after)))
        .map(([, label]) => 'removes ' + label);
    const added = WEAKENINGS.filter(([re]) => re.test(after) && !re.test(before)).map(([, label]) => label);
    // Grants need the project's other migrations to judge, so only callers that have them report those.
    const policies = detectOpened(file, rawBefore, rawAfter).filter(x => /policy/.test(x));
    return [...removed, ...added, ...policies];
}
/** Tables that already have Row Level Security, from SQL texts. */
function tablesWithRls(texts) {
    const out = new Set();
    for (const t of texts)
        for (const m of t.matchAll(/alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?([\w."]+)\s+enable\s+row\s+level\s+security/gi))
            out.add(m[1].replace(/"/g, '').toLowerCase().replace(/^public\./, ''));
    return out;
}
/** The project's other migrations: next to the edited file, or in supabase/migrations for SQL run directly. */
function migrations(cwd, file) {
    for (const dir of [dirname(resolve(cwd, file)), resolve(cwd, 'supabase/migrations')]) {
        try {
            const names = readdirSync(dir).filter(n => /\.sql$/i.test(n)).slice(-500);
            if (names.length)
                return names.map(n => { const f = join(dir, n); return statSync(f).size <= MAX_BYTES ? readFileSync(f, 'utf8') : ''; });
        }
        catch { /* no such folder */ }
    }
    return [];
}
const DOWN = /(?:^|[._/-])down\.sql$|--\s*(?:\+goose\s+down|migrate:down)/i;
export function downgradeGuard(tool, input, cwd) {
    if (!['Write', 'Edit', 'MultiEdit'].includes(tool))
        return null;
    const file = typeof input.file_path === 'string' ? input.file_path : '';
    if (!file)
        return null;
    let change = textOf(input);
    if (tool === 'Write') {
        if (typeof input.content !== 'string')
            return null;
        const full = isAbsolute(file) ? file : resolve(cwd, file);
        let before = '';
        try {
            if (existsSync(full) && statSync(full).isFile() && statSync(full).size <= MAX_BYTES)
                before = readFileSync(full, 'utf8');
        }
        catch { /* new file */ }
        change = { before, after: input.content };
    }
    if (!change)
        return null;
    if (tool !== 'Write' && TEST_FILE.test(file)) {
        // Apply the edit to the file on disk so tests can be named and compared whole.
        const full = isAbsolute(file) ? file : resolve(cwd, file);
        try {
            if (existsSync(full) && statSync(full).size <= MAX_BYTES) {
                const disk = readFileSync(full, 'utf8');
                const edits = Array.isArray(input.edits) ? input.edits.filter(isRecord) : [input];
                let next = disk, ok = true;
                for (const e of edits) {
                    const from = String(e.old_string ?? ''), to = String(e.new_string ?? '');
                    if (!from || !next.includes(from)) {
                        ok = false;
                        break;
                    }
                    next = e.replace_all === true ? next.split(from).join(to) : next.replace(from, () => to);
                }
                if (ok)
                    change = { before: disk, after: next };
            }
        }
        catch { /* fall back to the edit fragments */ }
    }
    const parts = detectDowngrade(file, change.before, change.after);
    // Judge the whole file too: an edit fragment like "using (true)" says nothing without its policy.
    const whole = editedFile(tool, input, cwd);
    if (whole) {
        const sql = /\.sql$/i.test(file);
        parts.push(...detectOpened(file, whole.before, whole.after, sql && /\bgrant\b/i.test(whole.after) ? tablesWithRls(migrations(cwd, file)) : undefined));
        if (sql && /migrations?\//i.test(file.replace(/\\/g, '/')) && !DOWN.test(file) && !DOWN.test(whole.after)) {
            const was = new Set(dropsTables(whole.before)), gone = dropsTables(whole.after).filter(t => !was.has(t));
            if (gone.length)
                parts.push('drops ' + gone.slice(0, 5).join(', ') + ' with all rows when this migration runs');
        }
    }
    if (tool !== 'Write' && !parts.length)
        parts.push(...weakensAppAccess(file, change.before, change.after, true));
    if (!parts.length)
        return null;
    return { decision: 'ask', reason: 'SafePush: this edit ' + [...new Set(parts)].join('; ') + '.\nFile: ' + file.replaceAll('\\', '/').split('/').slice(-3).join('/') + '\n' +
            'Agents sometimes weaken security to make an error or a failing test go away. Approve only if this change is intended; ' +
            'otherwise fix the underlying problem and keep the protection.' };
}
/** Commands that turn TLS certificate checks off for everything that follows. */
export function insecureCommand(tool, input) {
    if (!isShellTool(tool) || typeof input.command !== 'string')
        return null;
    const c = parseCommand(tool, input.command) ?? [];
    const off = /(?:^|[;&|\n(]\s*|\bexport\s+|\benv\s+|\$env:)(?:NODE_TLS_REJECT_UNAUTHORIZED|GIT_SSL_NO_VERIFY|PYTHONHTTPSVERIFY)\s*=\s*["']?(\w+)/.exec(input.command);
    const byVariable = !!off && (/GIT_SSL_NO_VERIFY/.test(off[0]) ? /^(?:1|true)$/i.test(off[1]) : off[1] === '0');
    const byConfig = c.some(x => (x.name === 'git' && x.args.some((a, i) => /^http\.(?:.*\.)?sslVerify$/i.test(a) && /^(?:false|0|off|no)$/i.test(x.args[i + 1] ?? '') || /^http\.(?:.*\.)?sslVerify=(?:false|0)$/i.test(a)))
        || (/^(?:npm|pnpm|yarn)$/.test(x.name) && /\bstrict-ssl[ =]false\b|enableStrictSsl false/.test(x.args.join(' '))));
    return byVariable || byConfig ? { decision: 'ask', reason: 'SafePush: this turns off TLS certificate checks, so a connection can be read or changed on the way. ' +
            'For a company or local certificate, add its CA instead (NODE_EXTRA_CA_CERTS, git config http.sslCAInfo, npm config set cafile).' } : null;
}

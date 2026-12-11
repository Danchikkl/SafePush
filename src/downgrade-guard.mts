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
import { existsSync, readFileSync, statSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';

type Json = Record<string, unknown>;
const isRecord = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
export type DowngradeDecision = { decision: 'ask'; reason: string } | null;

const PROTECTIONS: [RegExp, string][] = [
  [/enable\s+row\s+level\s+security/i, 'Row Level Security'],
  [/construct_?event(?:Async)?|verifyHeader|verify_header|ConstructEvent/i, 'Stripe webhook signature verification'],
  [/\bjwt\.verify\s*\(|\bjwtVerify\s*\(|\bjwt\.decode\([^)]*verify_signature['"]?\s*:\s*True/i, 'JWT signature verification'],
  [/\bcsrf\w*\s*\(|\bcsrfProtection\b|CsrfViewMiddleware|protect_from_forgery/i, 'CSRF protection'],
  [/\brateLimit\s*\(|\brate_limit\s*\(|\bfrom\s+['\"]express-rate-limit['\"]|require\(\s*['\"]express-rate-limit['\"]\s*\)|@limiter\.limit|\bThrottle\w*\s*\(/i, 'rate limiting'],
  [/\bhelmet\s*\(/, 'security headers (helmet)'],
  [/\brequest\.auth\s*!=\s*null|\bauth\.uid\s*(?:==|===)|\bauth\.uid\(\)\s*=/, 'an ownership/authentication check'],
];

const WEAKENINGS: [RegExp, string][] = [
  [/disable\s+row\s+level\s+security/i, 'disables Row Level Security'],
  [/\bcreate\s+policy\b(?![^;]*\bto\s+(?:service_role|authenticated)\s*(?:using|with)\b)[^;]*\bfor\s+(?:all|update|delete)\b[^;]*\busing\s*\(\s*true\s*\)/i, 'adds a policy that lets anyone, even without signing in, change every row'],
  [/\bcreate\s+policy\b[^;]*\bfor\s+(?:all|update|delete)\b[^;]*\bto\s+authenticated\s+using\s*\(\s*true\s*\)/i, 'adds a policy that lets any signed-in user change every row'],
  [/\ballow\s+[a-z,\s]*\b(?:write|create|update|delete)\b[a-z,\s]*(?::\s*if\s+true)?\s*;/, 'opens Firebase rules for writing'],
  [/"\.write"\s*:\s*(?:true|"true")/, 'opens a Realtime Database path for writing'],
  [/\brejectUnauthorized\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['"]?0\b|\bverify\s*=\s*False\b|\bInsecureSkipVerify\s*:\s*true\b/, 'turns off TLS certificate verification'],
  [/@csrf_exempt\b|skip_forgery_protection|skip_before_action\s+:verify_authenticity_token/, 'turns off CSRF protection'],
  [/\balgorithms\s*[=:]\s*\[\s*['"]none['"]|['"]verify_signature['"]\s*:\s*False/i, 'accepts unsigned JWTs'],
  [/eslint-disable(?:-next-line|-line)?\s+[\w/,\s-]*security|#\s*nosec\b|@SuppressWarnings\(["']?security/i, 'silences a security lint rule'],
  [/\bcreate\s+policy\b[^;]*(?:user_metadata|raw_user_meta_data)/i, 'adds a policy that trusts user_metadata, which every user can edit'],
  [/security_invoker\s*=\s*(?:false|off)\b/i, 'makes a view bypass Row Level Security'],
  [/^\s*verify_jwt\s*=\s*false\b/m, 'turns off JWT checks for a Supabase Edge Function'],
];

const TEST_FILE = /(?:^|[\\/])(?:tests?|__tests__|spec|specs|e2e)[\\/]|\.(?:test|spec)\.[cm]?[jt]sx?$|(?:^|[\\/])test_[^\\/]*\.py$|_test\.(?:py|go)$/i;
const TEST_SKIP = /\b(?:it|test|describe)\.(?:skip|only)\s*\(|\bx(?:it|describe|test)\s*\(|@pytest\.mark\.skip(?!if)|\bpytest\.skip\s*\(|\bt\.Skip\s*\(|@unittest\.skip|@Disabled\b|\btest\.todo\s*\(/;

const MAX_BYTES = 1_000_000;

function textOf(input: Json): { before: string; after: string } | null {
  if (typeof input.new_string === 'string' && typeof input.old_string === 'string') {
    return { before: input.old_string, after: input.new_string };
  }
  if (Array.isArray(input.edits)) {
    const edits = input.edits.filter(isRecord);
    return { before: edits.map(e => String(e.old_string ?? '')).join('\n'), after: edits.map(e => String(e.new_string ?? '')).join('\n') };
  }
  return null;
}

/**
 * What an edit of one file weakens, as short phrases ("removes Row Level Security", …).
 * Pure: shared by the hook, `scan --diff` and the GitHub history replay.
 */
// Prose, plans, lockfiles and vendored code describe or ship other people's code, not the app's.
const NOT_APP_CODE = /\.(?:md|mdx|txt|rst|adoc|lock)$|(?:^|\/)(?:package(?:-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?)$|(?:^|\/)(?:docs?|vendor|third_party|node_modules|site-packages|\.lovable|\.agents?|\.claude|\.cursor|skills)\//i;
/** Drops whole-line comments so that a removed comment mentioning a protection is not a removal. */
function code(text: string): string {
  return text.split('\n').filter(l => !/^\s*(?:\/\/|#(?!\s*nosec)|--|\*|\/\*)/.test(l)).join('\n');
}

export function detectDowngrade(file: string, rawBefore: string, rawAfter: string): string[] {
  if (NOT_APP_CODE.test(file.replace(/\\/g, '/'))) return [];
  // In test files only newly skipped tests count (tests quote insecure SQL and code on purpose),
  // and only in a test file that already existed: a new file that skips without a server is not a regression.
  if (TEST_FILE.test(file)) return rawBefore && TEST_SKIP.test(rawAfter) && !TEST_SKIP.test(rawBefore) ? ['skips or narrows tests (.skip / .only / xit / pytest skip) instead of fixing the code'] : [];
  const before = code(rawBefore), after = code(rawAfter);
  const removed = PROTECTIONS.filter(([re]) => re.test(before) && !re.test(after)).map(([, label]) => 'removes ' + label);
  const added = WEAKENINGS.filter(([re]) => re.test(after) && !re.test(before)).map(([, label]) => label);
  return [...removed, ...added];
}

export function downgradeGuard(tool: string, input: Json, cwd: string): DowngradeDecision {
  if (!['Write', 'Edit', 'MultiEdit'].includes(tool)) return null;
  const file = typeof input.file_path === 'string' ? input.file_path : '';
  if (!file) return null;
  let change = textOf(input);
  if (tool === 'Write') {
    if (typeof input.content !== 'string') return null;
    const full = isAbsolute(file) ? file : resolve(cwd, file);
    let before = '';
    try { if (existsSync(full) && statSync(full).isFile() && statSync(full).size <= MAX_BYTES) before = readFileSync(full, 'utf8'); } catch { /* new file */ }
    change = { before, after: input.content };
  }
  if (!change) return null;
  const parts = detectDowngrade(file, change.before, change.after);
  if (!parts.length) return null;
  return { decision: 'ask', reason:
    'SafePush: this edit to ' + file.replaceAll('\\', '/').split('/').slice(-3).join('/') + ' ' + parts.join('; ') + '. ' +
    'Agents sometimes weaken security to make an error or a failing test go away. Approve only if this change is intended; ' +
    'otherwise fix the underlying problem and keep the protection.' };
}

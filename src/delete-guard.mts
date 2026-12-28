/**
 * Deletions that look fine and are not: rm -rf "$BUILD_DIR"/* deletes the whole disk when
 * BUILD_DIR is empty. Checked in commands and in the shell scripts an agent writes, because the
 * script runs later, when nobody is looking at it.
 *
 *   deny  deleting a disk, a home folder or a system folder by name
 *   ask   deleting "$VAR"/…, where an empty VAR turns the path into one of those
 *
 * Narrow on purpose: rm -rf dist, node_modules, "$VAR" alone (an error when empty) and "$VAR"/cache
 * pass. So does a variable that is set, defaulted, required or checked in the same text. Textual, not
 * a sandbox: deletions from Python or other programs are not seen.
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { isShellTool, parsePowerShell, parseShell, type ShellCommand } from './shell.mjs';

type Json = Record<string, unknown>;
type Danger = { kind: 'root' | 'variable'; target: string; variable: string };
const isRecord = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const MAX_BYTES = 1_000_000;

const SYSTEM = 'bin|boot|dev|etc|home|lib|lib64|opt|proc|root|run|sbin|srv|sys|usr|usr/local|var|Users|System|Library|Applications|mnt|mnt/[a-z]|Volumes';
/** A whole disk, home folder or system folder, with or without a trailing slash or /*. */
const ROOT = new RegExp('^(?:/|/?(?:/(?:' + SYSTEM + '))|~|\\$\\{?HOME\\}?|\\$\\{?env:(?:USERPROFILE|SystemDrive|SystemRoot|HOMEDRIVE)\\}?|/(?:home|Users)/[^/*$]+|[A-Za-z]:|[A-Za-z]:/(?:Users(?:/[^/*$]+)?|Windows|Program Files(?: \\(x86\\))?))/?$', 'i');
const strip = (path: string) => path.replace(/\/+(?:\*|\.\*|\{[^}]*\}|\.)?$/, '') || '/';

function rootTarget(path: string): boolean {
  if (/^\/+(?:\*|\.\*|\.)?$/.test(path)) return true;
  return ROOT.test(strip(path));
}
/** The variable whose emptiness makes the path a root or system folder; null when it cannot. */
function emptyBecomesRoot(path: string): string | null {
  const m = /^((?:\$\{?(?:env:)?\w+\}?)+)(\/.*)$/i.exec(path);
  if (!m) return null;
  // "$ROOT/$NAME" needs two empty variables at once: too rare to ask about.
  return !m[2].includes('$') && rootTarget(m[2]) ? /\$\{?(?:env:)?(\w+)/i.exec(m[1])![1] : null;
}

const recursiveFlag = (a: string) => /^-[a-z]*r[a-z]*$/i.test(a) && !/^-(?:path|force|filter|include|exclude|literalpath|erroraction|credential|verbose|whatif|confirm)$/i.test(a) || a === '--recursive' || /^\/s$/i.test(a);
function targets(c: ShellCommand): string[] {
  if (/^(?:rm|Remove-Item|ri|rd|rmdir|del|erase)$/i.test(c.name)) {
    if (!c.args.some(recursiveFlag)) return [];
    return c.args.filter(a => !a.startsWith('-') && !/^\/[sqf]$/i.test(a)).flatMap(a => a.split(','));
  }
  if (c.name === 'find' && c.args.includes('-delete')) {
    // find / -name x -delete is a search, not a wipe: only an unfiltered find counts.
    if (c.args.some(a => /^-(?:i?name|i?path|i?regex|mtime|mmin|newer|size|user|empty)$/.test(a))) return [];
    return c.args.slice(0, Math.max(0, c.args.findIndex(a => a.startsWith('-'))));
  }
  return [];
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/** The same text makes sure the variable has a value before it is used. */
function guarded(name: string, text: string, powershell: boolean): boolean {
  const v = escape(name);
  if (/^(?:PWD|HOME)$/.test(name)) return true;
  if (powershell) {
    return /Set-StrictMode/i.test(text) || new RegExp('IsNullOr(?:Empty|WhiteSpace)\\(\\s*\\$(?:env:)?' + v + '\\b|(?:-not\\s+|!\\s*|\\(\\s*)\\$(?:env:)?' + v + '\\s*\\)|Mandatory[^$]{0,80}\\$' + v + '\\b', 'i').test(text)
      || [...text.matchAll(new RegExp('\\$(?:env:)?' + v + '\\s*=\\s*([^\\r\\n;]+)', 'gi'))].some(m => !/^(?:\$null|""|''|\$args|\$env:)/i.test(m[1].trim()));
  }
  if (/\bset\s+-[a-z]*u|\bset\s+-o\s+nounset|^#!.*\bbash\s+-[a-z]*u/m.test(text)) return true;
  if (new RegExp('\\$\\{' + v + ':[?=-][^}]|\\$\\{' + v + ':\\?\\}|-[nzd]\\s+"?\\$\\{?' + v + '\\b').test(text)) return true;
  return [...text.matchAll(new RegExp('(?:^|[\\s;&(])' + v + '=("[^"\\n]*"|\'[^\'\\n]*\'|\\$\\([^)\\n]*\\)[^\\s;&]*|[^\\s;&]*)', 'gm'))].some(m => {
    const value = m[1].replace(/^["']|["']$/g, '');
    if (/^\$\((?:mktemp|pwd|cd |git rev-parse)/.test(value)) return true;
    const literal = value.replace(/\$\([^)]*\)|\$\{?[\w@*#]+\}?|[/"'\s]/g, '');
    return literal.length > 0;
  });
}

/** `text`: the full script or command, used to see whether variables are set. */
export function dangerousDeletes(text: string, powershell = false): Danger[] {
  const parsed = powershell ? parsePowerShell(text) : parseShell(text);
  const commands: ShellCommand[] = parsed ?? text.split(/\r?\n|;|&&|\|\|/).flatMap(line => (powershell ? parsePowerShell(line) : parseShell(line)) ?? []);
  const found: Danger[] = [];
  // Tests often point HOME at a temporary folder first.
  const ownHome = /(?:^|[\s;])(?:export\s+)?HOME=/m.test(text);
  for (const c of commands) for (const target of targets(c)) {
    if (!target || (ownHome && /^\$\{?HOME\b/.test(target))) continue;
    if (rootTarget(target)) { found.push({ kind: 'root', target, variable: '' }); continue; }
    const variable = emptyBecomesRoot(target);
    if (variable && !guarded(variable, text, powershell)) found.push({ kind: 'variable', target, variable });
  }
  return found;
}
/** Makefiles: rm -rf $(BUILD_DIR)/* with BUILD_DIR never given a value in the file. */
function makefileDeletes(text: string): Danger[] {
  const found: Danger[] = [];
  for (const m of text.matchAll(/^\t.*\brm\s+-\w*r\w*\s+"?(\$[({](\w+)[)}]"?\/\*?)(?=\s|$)/gm)) {
    if (!new RegExp('^\\s*(?:export\\s+)?' + escape(m[2]) + '\\s*[:?+]?:?=\\s*\\S', 'm').test(text)) found.push({ kind: 'variable', target: m[1].replaceAll('"', ''), variable: m[2] });
  }
  return found;
}

function scriptKind(file: string, text: string): 'sh' | 'ps' | 'make' | null {
  if (/\.(?:sh|bash|zsh|ksh)$/i.test(file) || /^#!.*\b(?:ba|z|da|k)?sh\b/.test(text)) return 'sh';
  if (/\.(?:ps1|psm1)$/i.test(file)) return 'ps';
  if (/(?:^|[\\/])(?:GNU)?makefile$|\.mk$/i.test(file)) return 'make';
  return null;
}
const inspect = (kind: 'sh' | 'ps' | 'make', text: string) => kind === 'make' ? makefileDeletes(text) : dangerousDeletes(text, kind === 'ps');

function explain(d: Danger, where: string, powershell: boolean): { decision: 'ask' | 'deny'; reason: string } {
  if (d.kind === 'root') return { decision: 'deny', reason:
    'SafePush blocked ' + where + ': it deletes ' + d.target + ', a whole disk, home folder or system folder. ' +
    'Delete only the folder you created, by its full path. If the user really wants this, they can run it themselves.' };
  return { decision: 'ask', reason:
    'SafePush: ' + where + ' deletes ' + d.target + '. If ' + d.variable + ' is empty, that means the whole disk or a system folder.\n' +
    (powershell ? 'Safer: stop first when it is empty, for example: if (-not $' + d.variable + ') { throw "' + d.variable + ' is empty" }'
      : 'Safer: "${' + d.variable + ':?}"/… stops with an error when it is empty. In a Makefile, give the variable a value in the file.') };
}

export function deleteGuard(tool: string, input: Json, cwd: string): { decision: 'ask' | 'deny'; reason: string } | null {
  if (isShellTool(tool)) {
    if (typeof input.command !== 'string') return null;
    const found = dangerousDeletes(input.command, tool === 'PowerShell');
    const worst = found.find(d => d.kind === 'root') ?? found[0];
    return worst ? explain(worst, 'this command', tool === 'PowerShell') : null;
  }
  if (!['Write', 'Edit', 'MultiEdit'].includes(tool) || typeof input.file_path !== 'string') return null;
  const file = input.file_path;
  let before = '';
  try {
    const full = isAbsolute(file) ? file : resolve(cwd, file);
    if (existsSync(full) && statSync(full).isFile() && statSync(full).size <= MAX_BYTES) before = readFileSync(full, 'utf8');
  } catch { /* a new or unreadable file */ }
  let after = before;
  if (tool === 'Write') after = typeof input.content === 'string' ? input.content : '';
  else for (const e of Array.isArray(input.edits) ? input.edits.filter(isRecord) : [input]) {
    const from = String(e.old_string ?? ''), to = String(e.new_string ?? '');
    if (from && after.includes(from)) after = e.replace_all === true ? after.split(from).join(to) : after.replace(from, () => to);
    else after += '\n' + to;
  }
  if (after.length > MAX_BYTES) return null;
  const kind = scriptKind(file, after);
  if (!kind) return null;
  // Only what this edit adds.
  const old = new Set(before ? inspect(kind, before).map(d => d.target) : []);
  const found = inspect(kind, after).filter(d => !old.has(d.target));
  const worst = found.find(d => d.kind === 'root') ?? found[0];
  return worst ? explain(worst, 'this script (' + file.replaceAll('\\', '/').split('/').pop() + ')', kind === 'ps') : null;
}

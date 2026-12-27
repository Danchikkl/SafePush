/**
 * Scan a repository published on GitHub without running anything from it.
 *
 *   safepush scan github:owner/repo [--history=N] [--json | --disclosure]
 *
 * Safety model: the repository is untrusted and may be malicious.
 * - Bare clone: no working tree is created, so no file from the repository is ever written
 *   to disk as a file (no checkout, no symlinks, no executables, no LFS smudge, no submodules).
 * - Clone hooks never come from a repository, and hooksPath points at an empty folder anyway.
 * - Content is read straight from Git objects with `git cat-file` and `git show`, with
 *   textconv, external diff drivers, filters and fsmonitor disabled, so no command configured
 *   for a path or attribute can run.
 * - Only HTTPS to github.com is allowed; owner and repo names are validated, so a spec can never
 *   become a local path, an `ext::` transport or a command-line option.
 * - The repository's own .safepush.json and `safepush-ignore` comments are NOT honoured: an
 *   untrusted repository must not be able to hide its own findings.
 * - The temporary clone is deleted when the scan ends, also on errors.
 * Network: this is the only SafePush command that uses the network (one `git clone`). It never
 * validates or uses any credential it finds.
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, statSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { addEvidence, priorityOrder } from './evidence.mjs';
import { scanEncoded } from './decode.mjs';
import { exposedSchemas, scanAppFile, scanSupabaseSql, usesSupabase } from './app-config.mjs';
import { reviewChangeSet } from './downgrade-guard.mjs';
import { isAgentConfig, isInstructionFile, scanAgentConfig, scanInstructionFile } from './agent-config.mjs';
import { finding, isEnvFile, isEnvTemplate, knownSecretProviders, scanContent } from './rules.mjs';
import type { Finding } from './types.mjs';

export interface RepoRef { owner: string; repo: string }
export interface RemoteFinding extends Finding {
  /** Commit where this was seen: HEAD for current code, the adding commit for history. */
  commit: string;
  /** false = no longer in the current code, but still readable in Git history. */
  inHead: boolean;
  /** In tests, docs, examples or Markdown: usually sample values, still worth a look for HIGH. */
  likelyExample: boolean;
  url: string;
}
/** A past commit that weakened security, found by replaying history through the downgrade check. */
export interface Regression {
  commit: string;
  date: string;
  file: string;
  changes: string[];
  url: string;
  /** The coding agent that made the commit, when its author or message says so; never an email. */
  agent: string | null;
}
export interface RemoteScanResult {
  repo: RepoRef & { url: string; head: string };
  filesScanned: number;
  commitsScanned: number;
  historyComplete: boolean;
  skipped: number;
  findings: RemoteFinding[];
  /** Present when the scan was asked to replay history (--regressions). */
  regressions?: Regression[];
}

export const DEFAULT_HISTORY = 200;
export const MAX_HISTORY = 2000;
const MAX_FILE_BYTES = 1_000_000;
const MAX_FILES = 20_000;
const MAX_CLONE_BYTES = 1_000_000_000;
const CLONE_TIMEOUT_MS = 300_000;
const skipExtensions = /\.(?:png|jpe?g|gif|webp|pdf|zip|gz|7z|mp3|mp4|woff2?|ico|lock)$/i;
const skipDirectories = /(?:^|\/)(?:node_modules|dist|build|\.next|\.nuxt|\.output|coverage|\.turbo|\.svelte-kit|\.venv|venv|__pycache__)\//;

const OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const REPO = /^(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$/;

/** Accepts `github:owner/repo` and `https://github.com/owner/repo[.git][/]` only. */
export function parseRepoSpec(spec: string): RepoRef | null {
  // Forgive common mix-ups: "github:https://github.com/o/r", "github.com/o/r", "www.github.com/o/r".
  spec = spec.trim().replace(/^github:(?=https:\/\/)/i, '').replace(/^(?:www\.)?github\.com\//i, 'https://github.com/');
  const m = /^github:([^/\s]+)\/([^/\s]+)$/.exec(spec)
    ?? /^https:\/\/(?:www\.)?github\.com\/([^/\s?#]+)\/([^/\s?#]+?)(?:\.git)?\/?$/.exec(spec);
  if (!m) return null;
  const [owner, repo] = [m[1], m[2].replace(/\.git$/, '')];
  return OWNER.test(owner) && REPO.test(repo) ? { owner, repo } : null;
}
export function isRemoteSpec(arg: string): boolean {
  return /^github:/.test(arg) || /^(?:https?:\/\/)?(?:www\.)?github\.com\//i.test(arg);
}

// Everything Git could run on its own is switched off for every call.
function hardening(emptyDir: string): string[] {
  return [
    '-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always',
    '-c', 'core.hooksPath=' + emptyDir, '-c', 'core.fsmonitor=false',
    '-c', 'core.symlinks=false', '-c', 'core.sshCommand=false',
    '-c', 'diff.external=', '-c', 'filter.lfs.process=', '-c', 'filter.lfs.smudge=', '-c', 'filter.lfs.required=false',
    '-c', 'submodule.recurse=false', '-c', 'fetch.recurseSubmodules=false',
    '-c', 'safe.bareRepository=all',
  ];
}

function git(args: string[], opts: { cwd?: string; input?: Buffer | string; timeout?: number; maxBuffer?: number; emptyDir: string }): Buffer {
  const p = spawnSync('git', [...hardening(opts.emptyDir), ...args], {
    cwd: opts.cwd,
    input: opts.input,
    timeout: opts.timeout ?? 60_000,
    maxBuffer: opts.maxBuffer ?? 64 * 1024 * 1024,
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1', GIT_NO_REPLACE_OBJECTS: '1', GIT_ATTR_NOSYSTEM: '1', GIT_OPTIONAL_LOCKS: '0' },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  if (p.error) throw p.error;
  if (p.status !== 0 && args[0] === 'clone') {
    const text = String(p.stderr);
    if (/could not read Username|not found|terminal prompts disabled|Authentication failed/i.test(text)) throw new Error('GitHub has no public repository with that name. Check the spelling; private repositories are not supported.');
    if (/Could not resolve host|unable to access|timed out|Connection/i.test(text)) throw new Error('could not reach GitHub. Check your internet connection and try again.');
    throw new Error('could not download the repository: ' + (text.split('\n').find(l => /^(?:fatal|error):/.test(l)) ?? 'unknown Git error').slice(0, 200));
  }
  if (p.status !== 0) throw new Error('git ' + args[0] + ' failed: ' + String(p.stderr).split('\n').find(l => l.trim())?.slice(0, 200));
  return p.stdout;
}

function dirBytes(dir: string): number {
  let total = 0;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    total += e.isDirectory() ? dirBytes(p) : e.isFile() ? statSync(p).size : 0;
  }
  return total;
}
const isBinary = (b: Buffer) => b.subarray(0, 8192).includes(0);
export const isLikelyExample = (path: string) =>
  /(?:^|\/)(?:tests?|__tests__|spec|specs|e2e|fixtures?|__fixtures__|mocks?|__mocks__|docs?|documentation|examples?|samples?|demos?|guides?)\//i.test(path) ||
  /\.(?:md|mdx|rst|adoc|txt)$/i.test(path) || /(?:^|\/)README[^/]*$/i.test(path) || /(?:^|\/)[^/]*(?:demo|example|sample)[^/]*$/i.test(path) || /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(path);
const scannable = (path: string) => !skipExtensions.test(path) && !skipDirectories.test(path);

/** Reads blobs by id from `git cat-file --batch` (raw objects: no filters, no textconv). */
function readBlobs(repoDir: string, ids: string[], emptyDir: string): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  for (let i = 0; i < ids.length; i += 500) {
    const chunk = ids.slice(i, i + 500);
    const raw = git(['cat-file', '--batch'], { cwd: repoDir, input: chunk.join('\n') + '\n', maxBuffer: 600 * 1024 * 1024, emptyDir });
    let pos = 0;
    while (pos < raw.length) {
      const nl = raw.indexOf(10, pos);
      const [id, type, sizeText] = raw.subarray(pos, nl).toString('utf8').split(' ');
      if (type === 'missing' || !sizeText) { pos = nl + 1; continue; }
      const size = Number(sizeText);
      out.set(id, raw.subarray(nl + 1, nl + 1 + size));
      pos = nl + 1 + size + 1;
    }
  }
  return out;
}

function scanText(path: string, text: string, includeConfig: boolean): Finding[] {
  const found = [...scanContent(path, text), ...scanEncoded(path, text)];
  if (includeConfig && isAgentConfig(path)) found.push(...scanAgentConfig(path, text));
  if (includeConfig && isInstructionFile(path)) found.push(...scanInstructionFile(path, text));
  // App configuration is about the current code only, not history.
  if (includeConfig) found.push(...scanAppFile(path, text));
  return found;
}

// Names that usually hold credentials. Browser-public prefixes (VITE_, NEXT_PUBLIC_ …) are public by
// design, but a public prefix on a credential name is still reported.
const secretEnvName = /(?:SECRET|PASSWORD|PASSWD|PWD|TOKEN|PRIVATE|CREDENTIAL|API_?KEY|ACCESS_?KEY|AUTH_?KEY|SERVICE_?ROLE|DATABASE_URL|DB_URL|CONNECTION_STRING|DSN|WEBHOOK_(?:SECRET|URL|TOKEN|KEY)|SIGNING|ENCRYPTION|SESSION_KEY|COOKIE_KEY)/i;
const placeholderValue = /^(?:|""|''|changeme|change-me|replace[-_]?me|your[-_].*|xxx+|example.*|todo|<.*>|\$\{.*\})$/i;

/**
 * Values that are the same for everyone and grant nothing outside the developer's machine:
 * localhost URLs and the well-known keys of the local Supabase stack (`supabase start`).
 */
export function isLocalDevValue(value: string): boolean {
  if (/^[a-z][\w+.-]*:\/\/(?:[^@/\s]*@)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0|host\.docker\.internal|\[::1\])(?::\d+)?(?:[/?#]|$)/i.test(value)) return true;
  if (value === 'super-secret-jwt-token-with-at-least-32-characters-long') return true;
  // Publishable keys are meant to ship in the browser.
  if (/^(?:sb_publishable_|pk_(?:live|test)_|pk\.)/.test(value)) return true;
  const jwt = /^eyJ[\w-]+\.(eyJ[\w-]+)\.[\w-]+$/.exec(value);
  if (jwt) {
    try { return JSON.parse(Buffer.from(jwt[1], 'base64url').toString('utf8')).iss === 'supabase-demo'; } catch { return false; }
  }
  return false;
}

/** Classifies a committed env file by what it holds: credentials, or only public settings. */
export function classifyEnvFile(text: string): { secretNames: number; names: number } {
  let names = 0, secretNames = 0;
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (!m) continue;
    names++;
    const value = m[2].trim().replace(/^(['"])(.*)\1$/, '$2');
    if (isLocalDevValue(value)) continue;
    if ((secretEnvName.test(m[1]) && !placeholderValue.test(value)) || knownSecretProviders(value).length) secretNames++;
  }
  return { secretNames, names };
}

const trackedEnv = (path: string, text: string) => {
  const { secretNames, names } = classifyEnvFile(text);
  if (secretNames) {
    return finding('TRACKED_ENV_FILE', 'high', path, undefined,
      'Environment file with credentials is committed (' + secretNames + ' credential-like variable' + (secretNames > 1 ? 's' : '') + ')',
      'A .env file with credential-like variables is in Git, so anyone who can read the repository can read them.',
      'Rotate every credential in it first, then remove the file from Git and add .env rules to .gitignore. Old commits still contain it.');
  }
  return finding('TRACKED_ENV_FILE', 'medium', path, undefined,
    'Environment file is committed, but no credential-like variables were found (' + names + ' variable' + (names === 1 ? '' : 's') + ')',
    'Probably public settings such as site URLs. Not a leak by itself, but secrets added to this file later would be published.',
    'Check the variable names. Keep .env files out of Git and commit a .env.example instead.');
};

/** One commit's added lines per file, with their line numbers in the new file. */
function addedLines(patch: string): Map<string, { lines: string[]; numbers: number[]; newFile: boolean }> {
  const files = new Map<string, { lines: string[]; numbers: number[]; newFile: boolean }>();
  let current: { lines: string[]; numbers: number[]; newFile: boolean } | null = null;
  let next = 0;
  let pendingNew = false;
  for (const line of patch.split('\n')) {
    if (line.startsWith('diff --git ')) { current = null; pendingNew = false; continue; }
    if (line.startsWith('new file mode')) { pendingNew = true; continue; }
    if (line.startsWith('+++ ')) {
      const path = line.slice(4).replace(/^b\//, '');
      if (path === '/dev/null') { current = null; continue; }
      current = files.get(path) ?? { lines: [], numbers: [], newFile: pendingNew };
      files.set(path, current);
      continue;
    }
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
    if (hunk) { next = Number(hunk[1]); continue; }
    if (current && line.startsWith('+')) { current.lines.push(line.slice(1)); current.numbers.push(next++); }
    else if (current && line.startsWith(' ')) next++;
  }
  return files;
}

export function scanRemote(ref: RepoRef, historyDepth = DEFAULT_HISTORY, options: { regressions?: boolean } = {}): RemoteScanResult {
  const depth = Math.max(0, Math.min(MAX_HISTORY, Math.floor(historyDepth)));
  const work = mkdtempSync(join(tmpdir(), 'safepush-remote-'));
  const emptyDir = join(work, 'no-hooks');
  const repoDir = join(work, 'repo.git');
  mkdirSync(emptyDir);
  try {
    // depth + 1 so that every scanned commit still has its parent and shows a real diff.
    git(['clone', '--bare', '--single-branch', '--no-tags', '--depth', String(depth + 1), '--',
      'https://github.com/' + ref.owner + '/' + ref.repo + '.git', repoDir], { timeout: CLONE_TIMEOUT_MS, emptyDir });
    if (dirBytes(repoDir) > MAX_CLONE_BYTES) throw new Error('Repository is larger than 1 GB; not scanned.');
    const result = scanBareRepo(repoDir, ref, depth, emptyDir);
    if (options.regressions) result.regressions = replayRegressions(repoDir, ref, depth, emptyDir);
    return result;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

/** Scans an already-cloned bare repository. Exported for tests; never checks anything out. */
export function scanBareRepo(repoDir: string, ref: RepoRef, depth: number, emptyDir: string): RemoteScanResult {
  const url = 'https://github.com/' + ref.owner + '/' + ref.repo;
  {
    const head = git(['rev-parse', 'HEAD'], { cwd: repoDir, emptyDir }).toString().trim();
    const link = (sha: string, path: string, line?: number) =>
      url + '/blob/' + sha + '/' + path.split('/').map(encodeURIComponent).join('/') + (line ? '#L' + line : '');

    // 1. Current code: every blob in the HEAD tree.
    const tree = git(['ls-tree', '-r', '-z', '-l', '--full-tree', 'HEAD'], { cwd: repoDir, emptyDir }).toString('utf8').split('\0').filter(Boolean);
    if (tree.length > MAX_FILES) throw new Error('Repository has more than ' + MAX_FILES + ' files; not scanned.');
    const wanted: { id: string; path: string }[] = [];
    const findings: Omit<RemoteFinding, 'likelyExample'>[] = [];
    let skipped = 0;
    for (const entry of tree) {
      const tab = entry.indexOf('\t');
      const [mode, type, id, size] = entry.slice(0, tab).split(/\s+/);
      const path = entry.slice(tab + 1);
      if (type !== 'blob' || mode === '120000') continue; // submodules and symlinks are never followed
      const envFile = isEnvFile(path) && !isEnvTemplate(path);
      if (envFile && Number(size) <= MAX_FILE_BYTES) wanted.push({ id, path });
      else if (envFile) findings.push({ ...trackedEnv(path, ''), commit: head, inHead: true, url: link(head, path) });
      if (envFile) continue;
      if (!scannable(path)) continue;
      if (Number(size) > MAX_FILE_BYTES) { skipped++; continue; }
      wanted.push({ id, path });
    }
    const blobs = readBlobs(repoDir, [...new Set(wanted.map(w => w.id))], emptyDir);
    let filesScanned = 0;
    const sqlFiles: { path: string; text: string }[] = [];
    let packageJson = '';
    let supabaseConfig = '';
    for (const { id, path } of wanted) {
      const data = blobs.get(id);
      if (!data || isBinary(data)) { skipped++; continue; }
      if (isEnvFile(path) && !isEnvTemplate(path)) findings.push({ ...trackedEnv(path, data.toString('utf8')), commit: head, inHead: true, url: link(head, path) });
      filesScanned++;
      const text = data.toString('utf8');
      for (const f of scanText(path, text, true)) findings.push({ ...f, commit: head, inHead: true, url: link(head, path, f.line) });
      if (/\.sql$/i.test(path)) sqlFiles.push({ path, text });
      if (path === 'package.json') packageJson = text;
      if (path === 'supabase/config.toml') supabaseConfig = text;
    }
    const treePaths = tree.map(e => e.slice(e.indexOf('\t') + 1));
    if (usesSupabase(treePaths, packageJson)) {
      for (const f of scanSupabaseSql(sqlFiles, exposedSchemas(supabaseConfig))) findings.push({ ...f, commit: head, inHead: true, url: link(head, f.file, f.line) });
    }

    // 2. History: lines added by each of the last `depth` commits, newest first.
    const key = (f: Finding) => f.rule + '\0' + f.file + '\0' + f.title;
    const inHead = new Set(findings.map(key));
    const historical = new Map<string, Omit<RemoteFinding, 'likelyExample'>>();
    const commits = depth ? git(['rev-list', '--max-count=' + depth, 'HEAD'], { cwd: repoDir, emptyDir }).toString().split('\n').filter(Boolean) : [];
    const shallowRoot = git(['rev-parse', '--is-shallow-repository'], { cwd: repoDir, emptyDir }).toString().trim() === 'true';
    let commitsScanned = 0;
    for (const sha of commits) {
      let patch: string;
      try {
        patch = git(['show', '--format=', '--patch', '--no-color', '--no-ext-diff', '--no-textconv', '--unified=0',
          '--diff-filter=AMR', '--no-renames', sha], { cwd: repoDir, emptyDir, maxBuffer: 64 * 1024 * 1024 }).toString('utf8');
      } catch { skipped++; continue; }
      commitsScanned++;
      for (const [path, added] of addedLines(patch)) {
        const found: Finding[] = [];
        if (added.newFile && isEnvFile(path) && !isEnvTemplate(path)) found.push(trackedEnv(path, added.lines.join('\n')));
        if (scannable(path) && added.lines.join('\n').length <= MAX_FILE_BYTES) {
          for (const f of scanText(path, added.lines.join('\n'), false)) found.push({ ...f, line: f.line ? added.numbers[f.line - 1] : undefined });
        }
        for (const f of found) {
          const k = key(f);
          if (inHead.has(k)) continue;
          // Walking newest to oldest: the last write keeps the commit that first added it.
          historical.set(k, { ...f, commit: sha, inHead: false, url: link(sha, path, f.line) });
        }
      }
    }
    const all = [...findings, ...historical.values()]
      .map(f => ({ ...addEvidence(f, 'workspace'), commit: f.commit, inHead: f.inHead, url: f.url, likelyExample: isLikelyExample(f.file) }) as RemoteFinding);
    const rank = (f: RemoteFinding) => (f.severity === 'high' ? 0 : 2) + (f.likelyExample ? 1 : 0);
    all.sort((a, b) => rank(a) - rank(b) || priorityOrder(a.priority) - priorityOrder(b.priority) || Number(b.inHead) - Number(a.inHead) || a.file.localeCompare(b.file));
    return {
      repo: { ...ref, url, head },
      filesScanned, commitsScanned, skipped, findings: all,
      // Shallow means older commits exist that were not downloaded or scanned.
      historyComplete: !shallowRoot,
    };
  }
}

/* ------------------------------------------------------------------ disclosure draft */

const CREDENTIAL_RULES = new Set(['KNOWN_SECRET', 'ENCODED_SECRET', 'AGENT_CONFIG_SECRET', 'TRACKED_ENV_FILE']);
const DATA_ACCESS_RULES = new Set(['SUPABASE_RLS_DISABLED', 'SUPABASE_POLICY_OPEN', 'FIREBASE_RULES_OPEN', 'SUPABASE_DEFINER_EXPOSED', 'SUPABASE_VIEW_BYPASSES_RLS', 'SUPABASE_POLICY_USER_METADATA']);

/** A private report for the repository owner: locations and steps, never values. */
export function disclosureDraft(result: RemoteScanResult): { text: string; included: number; omitted: number } {
  const included = result.findings.filter(f => f.severity === 'high' && (CREDENTIAL_RULES.has(f.rule) || DATA_ACCESS_RULES.has(f.rule)));
  const omitted = result.findings.length - included.length;
  const name = result.repo.owner + '/' + result.repo.repo;
  const credentials = included.some(f => CREDENTIAL_RULES.has(f.rule));
  const dataAccess = included.some(f => DATA_ACCESS_RULES.has(f.rule));
  const what = credentials && dataAccess ? 'exposed credentials and database access rules that look open'
    : credentials ? 'exposed credentials' : 'database access rules that look open to anyone';
  const items = included.map(f => '- ' + f.title + ': `' + f.file + (f.line ? ':' + f.line : '') + '`' +
    (f.inHead ? '' : ' (removed from the current code, but still in Git history, commit ' + f.commit.slice(0, 7) + ')') +
    '\n  ' + f.url).join('\n');
  const steps: string[] = [];
  if (credentials) steps.push(
    'Revoke or rotate each credential with its provider first. Deleting it from the code is not enough: it stays in Git history and may already have been copied.',
    'Check the provider\'s logs and billing for activity you do not recognise.',
    'Load secrets from environment variables or a secret manager, and keep .env files out of Git.');
  if (dataAccess) steps.push(
    'Check the live database first: the repository may not match it. In Supabase, Dashboard > Advisors > Security lists tables without Row Level Security.',
    'Enable Row Level Security on every table the app\'s API can reach and limit policies to the row owner (for example using (auth.uid() = user_id)). For Firebase, require request.auth in the rules.',
    'If the data was open, check whether it was read or changed and whether users need to be told.');
  steps.push('Turn on GitHub secret scanning and push protection: Settings > Code security.');
  const text = [
    'Subject: Possible security issue in ' + name,
    '',
    'Hi,',
    '',
    'I found what looks like ' + what + ' in ' + name + '. I have not used, tested or accessed anything, ' +
    'and I am reporting this privately so you can fix it before someone else finds it.',
    '',
    'What I found:',
    items || '- (nothing to report)',
    '',
    'What I would do:',
    ...steps.map((s, i) => (i + 1) + '. ' + s),
    '',
    'These results come from reading the repository and may include false positives. Nothing was checked against any live service.',
    '',
    'I found this with SafePush, a free open-source security scanner: https://github.com/Danchikkl/SafePush',
    '',
    'Best regards,',
  ].join('\n');
  return { text, included: included.length, omitted };
}


/* ------------------------------------------------------------------ history replay */

// Coding agents leave recognisable authors or message trailers. Only the agent's name is kept.
const AGENTS: [RegExp, string][] = [
  [/lovable|gpt-engineer/i, 'Lovable'],
  [/\bclaude\b|anthropic\.com|claude code/i, 'Claude'],
  [/cursoragent|cursor\.com|\bcursor agent\b/i, 'Cursor'],
  [/copilot/i, 'Copilot'],
  [/devin-ai|\bdevin\b/i, 'Devin'],
  [/stackblitz|bolt\.new/i, 'Bolt'],
  [/replit/i, 'Replit'],
  [/\bcodex\b|chatgpt-codex|openai\.com/i, 'Codex'],
  [/\bv0\[bot\]|v0\.dev|vercel-v0/i, 'v0'],
  [/windsurf|codeium/i, 'Windsurf'],
  [/\baider\b/i, 'Aider'],
  [/jules\[bot\]|google-labs-jules/i, 'Jules'],
];
export function agentOf(author: string, message: string): string | null {
  const hay = author + '\n' + message.split('\n').filter(l => /co-authored-by|generated with|🤖|^\s*$/i.test(l) || /\[bot\]/.test(l)).join('\n');
  for (const [re, name] of AGENTS) if (re.test(author) || re.test(hay)) return name;
  return null;
}

/**
 * Replays the last `depth` commits: for every changed file, compares the version before and
 * after the commit with the same check the Claude Code hook uses, and reports commits that
 * weakened security. Reads Git objects only, like the rest of the remote scan.
 */
export function replayRegressions(repoDir: string, ref: RepoRef, depth: number, emptyDir: string): Regression[] {
  const url = 'https://github.com/' + ref.owner + '/' + ref.repo;
  const commits = depth ? git(['rev-list', '--max-count=' + depth, '--no-merges', 'HEAD'], { cwd: repoDir, emptyDir }).toString().split('\n').filter(Boolean) : [];
  const out: Regression[] = [];
  for (const sha of commits) {
    let meta: string[], changed: string[];
    try {
      meta = git(['log', '-1', '--format=%aI%x00%an <%ae>%x00%B', sha], { cwd: repoDir, emptyDir }).toString('utf8').split('\0');
      changed = git(['diff-tree', '-r', '--root', '--no-commit-id', '--name-status', '--no-renames', '-z', sha], { cwd: repoDir, emptyDir })
        .toString('utf8').split('\0').filter(Boolean);
    } catch { continue; }
    const files: { path: string; added: boolean }[] = [];
    for (let i = 0; i + 1 < changed.length; i += 2) {
      const status = changed[i], path = changed[i + 1];
      if ((status === 'M' || status === 'A') && scannable(path) && !path.includes('\n')) files.push({ path, added: status === 'A' });
    }
    if (!files.length) continue;
    const specs = files.flatMap(f => (f.added ? [sha + ':' + f.path] : [sha + '^:' + f.path, sha + ':' + f.path]));
    let blobs: Map<string, Buffer>;
    try { blobs = readBlobsBySpec(repoDir, specs, emptyDir); } catch { continue; }
    const agent = agentOf(meta[1] ?? '', meta[2] ?? '');
    const set: { path: string; before: string; after: string }[] = [];
    for (const f of files) {
      const after = blobs.get(sha + ':' + f.path);
      const before = f.added ? Buffer.alloc(0) : blobs.get(sha + '^:' + f.path);
      if (!after || !before || after.length > MAX_FILE_BYTES || before.length > MAX_FILE_BYTES || isBinary(after) || isBinary(before)) continue;
      set.push({ path: f.path, before: before.toString('utf8'), after: after.toString('utf8') });
    }
    for (const r of reviewChangeSet(set)) out.push({ commit: sha, date: (meta[0] ?? '').slice(0, 10), file: r.file, changes: r.changes, url: url + '/commit/' + sha, agent });
  }
  return out;
}

/** Like readBlobs, but by "<rev>:<path>" specs, keyed by the spec. */
function readBlobsBySpec(repoDir: string, specs: string[], emptyDir: string): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  const raw = git(['cat-file', '--batch'], { cwd: repoDir, input: specs.join('\n') + '\n', maxBuffer: 200 * 1024 * 1024, emptyDir });
  let pos = 0, i = 0;
  while (pos < raw.length && i < specs.length) {
    const nl = raw.indexOf(10, pos);
    const header = raw.subarray(pos, nl).toString('utf8');
    const parts = header.split(' ');
    if (parts[1] !== 'blob') { pos = nl + 1; i++; continue; } // "<spec> missing"
    const size = Number(parts[2]);
    out.set(specs[i], raw.subarray(nl + 1, nl + 1 + size));
    pos = nl + 1 + size + 1; i++;
  }
  return out;
}

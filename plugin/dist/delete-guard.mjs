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
 * a sandbox: a delete in a separate program is not seen. Relative paths are followed from the current
 * folder, so `cd / && rm -rf *` counts. Also covers wiping a disk (dd, mkfs), chmod/chown -R on a system
 * folder, and deleting the whole project or its .git folder (asks).
 */
import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { editedFile } from './edit.mjs';
import { isShellTool, parsePowerShell, parseShell } from './shell.mjs';
const SYSTEM = 'bin|boot|dev|etc|home|lib|lib64|opt|proc|root|run|sbin|srv|sys|usr|usr/local|var|Users|System|Library|Applications|mnt|mnt/[a-z]|Volumes';
/** A whole disk, home folder or system folder, with or without a trailing slash or /*. */
const ROOT = new RegExp('^(?:/|/?(?:/(?:' + SYSTEM + '))|~|\\$\\{?HOME\\}?|\\$\\{?env:(?:USERPROFILE|SystemDrive|SystemRoot|HOMEDRIVE)\\}?|/(?:home|Users)/[^/*$]+|[A-Za-z]:|[A-Za-z]:/(?:Users(?:/[^/*$]+)?|Windows|Program Files(?: \\(x86\\))?))/?$', 'i');
const strip = (path) => path.replace(/\/+(?:\*|\.\*|\{[^}]*\}|\.)?$/, '') || '/';
function rootTarget(path) {
    if (/^\/+(?:\*|\.\*|\.)?$/.test(path))
        return true;
    return ROOT.test(strip(path));
}
/** The variable whose emptiness makes the path a root or system folder; null when it cannot. */
function emptyBecomesRoot(path) {
    const m = /^((?:\$\{?(?:env:)?\w+\}?)+)(\/.*)$/i.exec(path);
    if (!m)
        return null;
    // "$ROOT/$NAME" needs two empty variables at once: too rare to ask about.
    return !m[2].includes('$') && rootTarget(m[2]) ? /\$\{?(?:env:)?(\w+)/i.exec(m[1])[1] : null;
}
const recursiveFlag = (a) => /^-[a-z]*r[a-z]*$/i.test(a) && !/^-(?:path|force|filter|include|exclude|literalpath|erroraction|credential|verbose|whatif|confirm)$/i.test(a) || a === '--recursive' || /^\/s$/i.test(a);
const FILTER = /^-(?:i?name|i?path|i?regex|mtime|mmin|newer|size|user|empty)$/;
function findRoots(c) {
    const at = c.args.findIndex(a => a.startsWith('-'));
    return at < 0 ? c.args : c.args.slice(0, at);
}
function targets(c) {
    if (/^(?:rm|Remove-Item|ri|rd|rmdir|del|erase)$/i.test(c.name)) {
        if (!c.args.some(recursiveFlag))
            return [];
        return c.args.filter(a => !a.startsWith('-') && !/^\/[sqf]$/i.test(a)).flatMap(a => a.split(','));
    }
    if (c.name === 'find' && c.args.includes('-delete')) {
        // find / -name x -delete is a search, not a wipe: only an unfiltered find counts.
        if (c.args.some(a => /^-(?:i?name|i?path|i?regex|mtime|mmin|newer|size|user|empty)$/.test(a)))
            return [];
        return findRoots(c);
    }
    return [];
}
const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/** The same text makes sure the variable has a value before it is used. */
function guarded(name, text, powershell) {
    const v = escape(name);
    if (/^(?:PWD|HOME)$/.test(name))
        return true;
    if (powershell) {
        return /Set-StrictMode/i.test(text) || new RegExp('IsNullOr(?:Empty|WhiteSpace)\\(\\s*\\$(?:env:)?' + v + '\\b|(?:-not\\s+|!\\s*|\\(\\s*)\\$(?:env:)?' + v + '\\s*\\)|Mandatory[^$]{0,80}\\$' + v + '\\b', 'i').test(text)
            || [...text.matchAll(new RegExp('\\$(?:env:)?' + v + '\\s*=\\s*([^\\r\\n;]+)', 'gi'))].some(m => !/^(?:\$null|""|''|\$args|\$env:)/i.test(m[1].trim()));
    }
    if (/\bset\s+-[a-z]*u|\bset\s+-o\s+nounset|^#!.*\bbash\s+-[a-z]*u/m.test(text))
        return true;
    if (new RegExp('\\$\\{' + v + ':[?=-][^}]|\\$\\{' + v + ':\\?\\}|-[nzd]\\s+"?\\$\\{?' + v + '\\b').test(text))
        return true;
    return [...text.matchAll(new RegExp('(?:^|[\\s;&(])' + v + '=("[^"\\n]*"|\'[^\'\\n]*\'|\\$\\([^)\\n]*\\)[^\\s;&]*|[^\\s;&]*)', 'gm'))].some(m => {
        const value = m[1].replace(/^["']|["']$/g, '');
        if (/^\$\((?:mktemp|pwd|cd |git rev-parse)/.test(value))
            return true;
        const literal = value.replace(/\$\([^)]*\)|\$\{?[\w@*#]+\}?|[/"'\s]/g, '');
        return literal.length > 0;
    });
}
/** Joins and normalises paths with / separators on every platform. */
function join(base, path) {
    const full = /^(?:\/|[A-Za-z]:)/.test(path) ? path : base + '/' + path, out = [];
    for (const part of full.split('/')) {
        if (part === '..') {
            if (out.length > 1 || out[0] === '')
                out.length > 1 && out.pop();
        }
        else if (part !== '.' && (part || !out.length))
            out.push(part);
    }
    return out.join('/') || '/';
}
const slashes = (p) => p.replaceAll('\\', '/');
/** One spelling for a folder: Windows also accepts C:\\Users\\RUNNER~1 for C:\\Users\\runneradmin. */
const realFolder = (p) => { try {
    return slashes(realpathSync.native(p));
}
catch {
    return slashes(p);
} };
/** Windows paths are compared without regard to case. */
const fold = (p) => /^[A-Za-z]:/.test(p) ? p.toLowerCase() : p;
const BLOCK_DEVICE = /^\/dev\/(?:sd|hd|vd|xvd|nvme|mmcblk|r?disk)\w*/;
/** shutil.rmtree("/"), fs.rmSync(os.homedir()) and the like, in inline code. */
const CODE_DELETE = /\b(?:rmtree|rmSync|rmdirSync|rm|rm_rf|removeSync|rimraf(?:\.sync)?)\s*\(\s*(["'](?:\/|~\/?|\/(?:etc|usr|home|Users|var)\/?|[A-Za-z]:[\\/]*)["']|(?:os\.)?(?:path\.)?expanduser\(\s*["']~["']\s*\)|(?:os\.)?homedir\(\)|(?:pathlib\.)?Path\.home\(\)|process\.env\.HOME\b|os\.environ\[["']HOME["']\])\s*[,)]/;
/** `text`: the full script or command, used to see whether variables are set. `where`: the folder and project a command runs in; unknown for a script. */
export function dangerousDeletes(text, powershell = false, where) {
    const parsed = powershell ? parsePowerShell(text) : parseShell(text);
    const commands = parsed ?? text.split(/\r?\n|;|&&|\|\|/).flatMap(line => (powershell ? parsePowerShell(line) : parseShell(line)) ?? []);
    const found = [];
    // Tests often point HOME at a temporary folder first.
    const ownHome = /(?:^|[\s;])(?:export\s+)?HOME=/m.test(text);
    const home = realFolder(homedir()), repo = where?.repo ? fold(realFolder(where.repo)) : null;
    let dir = where ? realFolder(where.cwd) : '';
    let walked = null;
    for (const c of commands) {
        if (/^(?:cd|pushd|Set-Location|sl|chdir)$/i.test(c.name)) {
            const to = (c.args.find(a => !a.startsWith('-')) ?? '~').replace(/^(?:~|\$\{?HOME\}?)(?=\/|$)/, home);
            dir = to.includes('$') ? '' : /^(?:\/|[A-Za-z]:)/.test(to) ? join('', to) : dir && join(dir, to);
            continue;
        }
        const add = (kind, target) => found.push({ kind, target, variable: '' });
        if (/^mkfs(?:\.|$)/.test(c.name) && c.args.some(a => BLOCK_DEVICE.test(a)))
            add('disk', c.args.find(a => BLOCK_DEVICE.test(a)));
        for (const a of [...c.outputs, ...(c.name === 'dd' ? c.args.filter(x => x.startsWith('of=')).map(x => x.slice(3)) : [])])
            if (BLOCK_DEVICE.test(a))
                add('disk', a);
        if (/^(?:chmod|chown|chgrp)$/.test(c.name) && c.args.some(a => /^-\w*R|^--recursive$/.test(a)))
            for (const a of c.args.slice(1))
                if (!a.startsWith('-') && rootTarget(a))
                    add('disk', a);
        if (/^(?:python[\d.]*|py|node|deno|bun|ruby|perl)$/.test(c.name)) {
            const m = CODE_DELETE.exec(c.heredoc + '\n' + c.args.join('\n'));
            if (m)
                add('root', m[1]);
        }
        // find / -type f -exec rm {} +  is split into find and rm
        if (c.name === 'find')
            walked = c;
        if (/^(?:rm|unlink|shred)$/.test(c.name) && c.viaXargs && walked && !walked.args.some(a => FILTER.test(a)))
            for (const t of findRoots(walked))
                if (rootTarget(t))
                    add('root', t);
        for (const target of targets(c)) {
            if (dir && target && !/[$~]/.test(target)) {
                const full = join(dir, /^\*$|^\.\*$/.test(target) ? '.' : strip(target));
                if (!rootTarget(target) && (rootTarget(full) || fold(full) === fold(home))) {
                    add('root', target + ' in ' + dir);
                    continue;
                }
                if (repo && !rootTarget(target) && (fold(full) === repo || repo.startsWith(fold(full) + '/') || fold(full) === repo + '/.git')) {
                    add('project', target);
                    continue;
                }
            }
            if (!target || (ownHome && /^\$\{?HOME\b/.test(target)))
                continue;
            if (rootTarget(target)) {
                found.push({ kind: 'root', target, variable: '' });
                continue;
            }
            const variable = emptyBecomesRoot(target);
            if (variable && !guarded(variable, text, powershell))
                found.push({ kind: 'variable', target, variable });
        }
    }
    return found;
}
/** Makefiles: rm -rf $(BUILD_DIR)/* with BUILD_DIR never given a value in the file. */
function makefileDeletes(text) {
    const found = [];
    for (const m of text.matchAll(/^\t.*\brm\s+-\w*r\w*\s+"?(\$[({](\w+)[)}]"?\/\*?)(?=\s|$)/gm)) {
        if (!new RegExp('^\\s*(?:export\\s+)?' + escape(m[2]) + '\\s*[:?+]?:?=\\s*\\S', 'm').test(text))
            found.push({ kind: 'variable', target: m[1].replaceAll('"', ''), variable: m[2] });
    }
    return found;
}
function scriptKind(file, text) {
    if (/\.(?:sh|bash|zsh|ksh)$/i.test(file) || /^#!.*\b(?:ba|z|da|k)?sh\b/.test(text))
        return 'sh';
    if (/\.(?:ps1|psm1)$/i.test(file))
        return 'ps';
    if (/(?:^|[\\/])(?:GNU)?makefile$|\.mk$/i.test(file))
        return 'make';
    return null;
}
const inspect = (kind, text) => kind === 'make' ? makefileDeletes(text) : dangerousDeletes(text, kind === 'ps');
function explain(d, where, powershell) {
    if (d.kind === 'disk')
        return { decision: 'deny', reason: 'SafePush blocked ' + where + ': it overwrites or changes everything on ' + d.target + '. If the user really wants this, they can run it themselves.' };
    if (d.kind === 'project')
        return { decision: 'ask', reason: 'SafePush: ' + where + ' deletes ' + d.target + ', which is ' + (/\.git\/?$/.test(d.target) ? 'the whole Git history of this project, including commits that were never pushed.' : 'the whole project folder.') + '\nDelete only the folder you mean, by name.' };
    if (d.kind === 'root')
        return { decision: 'deny', reason: 'SafePush blocked ' + where + ': it deletes ' + d.target + ', a whole disk, home folder or system folder. ' +
                'Delete only the folder you created, by its full path. If the user really wants this, they can run it themselves.' };
    return { decision: 'ask', reason: 'SafePush: ' + where + ' deletes ' + d.target + '. If ' + d.variable + ' is empty, that means the whole disk or a system folder.\n' +
            (powershell ? 'Safer: stop first when it is empty, for example: if (-not $' + d.variable + ') { throw "' + d.variable + ' is empty" }'
                : 'Safer: "${' + d.variable + ':?}"/… stops with an error when it is empty. In a Makefile, give the variable a value in the file.') };
}
export function deleteGuard(tool, input, cwd, repo = null) {
    if (isShellTool(tool)) {
        if (typeof input.command !== 'string')
            return null;
        const found = dangerousDeletes(input.command, tool === 'PowerShell', { cwd, repo });
        const worst = found.find(d => d.kind === 'root' || d.kind === 'disk') ?? found[0];
        return worst ? explain(worst, 'this command', tool === 'PowerShell') : null;
    }
    const change = editedFile(tool, input, cwd);
    if (!change)
        return null;
    const { file, before, after } = change;
    const kind = scriptKind(file, after);
    if (!kind)
        return null;
    // Only what this edit adds.
    const old = new Set(before ? inspect(kind, before).map(d => d.target) : []);
    const found = inspect(kind, after).filter(d => !old.has(d.target));
    const worst = found.find(d => d.kind === 'root') ?? found[0];
    return worst ? explain(worst, 'this script (' + file.replaceAll('\\', '/').split('/').pop() + ')', kind === 'ps') : null;
}
